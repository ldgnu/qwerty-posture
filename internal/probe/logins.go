package probe

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/guard"
	"github.com/ldgnu/qwerty-posture/internal/model"
)

const checkLogins = "system.logins"

type lastRecord struct {
	User string
	TTY  string
	Host string
	Time time.Time
}

var monthNames = map[string]time.Month{
	"Jan": time.January, "Feb": time.February, "Mar": time.March,
	"Apr": time.April, "May": time.May, "Jun": time.June,
	"Jul": time.July, "Aug": time.August, "Sep": time.September,
	"Oct": time.October, "Nov": time.November, "Dec": time.December,
}

func Logins(c *Ctx) CheckResult {
	res := NewResult(checkLogins)
	if c.Runner == nil {
		res.Status = StatusSkipped
		res.Note = "sin runner"
		return res
	}
	now := time.Now()
	if c.Clock != nil {
		now = c.Clock.Now()
	}
	ctx := c.Context
	if ctx == nil {
		ctx = context.Background()
	}

	lastOut, lastErr, lastTimedOut, lastOK := runLastCommand(c, ctx, "last")
	if !lastOK {
		if lastTimedOut || errors.Is(lastErr, context.DeadlineExceeded) {
			res.Status = StatusTimeout
			res.Note = "timeout last"
			res.AddWarning("system.logins: timeout en last")
		} else if lastErr != nil {
			res.Status = StatusSkipped
			res.Note = "last no disponible"
			res.AddSkipped("not_found", "", "last")
			res.AddWarning("system.logins: last no disponible; logins omitidos")
		} else {
			res.Status = StatusError
			res.Note = "error last"
			res.AddWarning("system.logins: no pude ejecutar last")
		}
	}

	seenSuccess := map[string]bool{}
	if lastOK {
		for _, rec := range parseLastOutput(string(lastOut), now) {
			key := "login:" + rec.User + "@" + rec.Host + "@" + rec.TTY
			if seenSuccess[key] {
				continue
			}
			seenSuccess[key] = true
			remote := isRemoteHost(rec.Host)
			remoteStr := "false"
			if remote {
				remoteStr = "true"
			}
			res.Items = append(res.Items, model.Item{
				Check: checkLogins,
				Key:   key,
				Hash:  model.HashString(rec.User + "@" + rec.Host + "@" + rec.TTY),
				Meta: map[string]string{
					"kind":   "login",
					"user":   rec.User,
					"host":   rec.Host,
					"tty":    rec.TTY,
					"remote": remoteStr,
				},
			})
		}
	}

	// lastb: fallidos (puede requerir permisos).
	if _, err := c.Runner.LookPath("lastb"); err != nil {
		res.AddSkipped("not_found", "", "lastb")
		res.AddWarning("system.logins: lastb no disponible; fallidos omitidos")
	} else {
		bRes, bErr, bTimedOut := runLastWithFallback(c, ctx, "lastb")
		combinedErr := strings.ToLower(string(bRes.Stderr))
		permissionProblem := strings.Contains(combinedErr, "could not open") || strings.Contains(combinedErr, "permission denied") || errors.Is(bErr, context.DeadlineExceeded) == false && bErr != nil && isPermission(bErr)
		if bTimedOut || errors.Is(bErr, context.DeadlineExceeded) {
			res.AddSkipped(StatusTimeout, "", "lastb")
			res.AddWarning("system.logins: timeout en lastb")
		} else if permissionProblem || (bErr != nil && isPermission(bErr)) || (bRes.ExitCode != 0 && len(strings.TrimSpace(string(bRes.Stdout))) == 0) {
			res.AddSkipped(StatusPermissionDenied, "", "lastb")
			res.AddWarning("system.logins: sin permisos para leer btmp (lastb); fallidos omitidos")
		} else if bErr != nil {
			res.AddWarning(fmt.Sprintf("system.logins: lastb falló: %v", bErr))
		} else {
			records := parseLastOutput(string(bRes.Stdout), now)
			cutoff := now.Add(-24 * time.Hour)
			counts24 := map[string]int{}
			seenFail := map[string]bool{}
			for _, rec := range records {
				user := rec.User
				if user == "" {
					user = "unknown"
				}
				src := user + "@" + rec.Host
				remote := isRemoteHost(rec.Host)
				remoteStr := "false"
				if remote {
					remoteStr = "true"
				}
				if !seenFail[src] {
					seenFail[src] = true
					res.Items = append(res.Items, model.Item{
						Check: checkLogins,
						Key:   "fail:" + src,
						Hash:  model.HashString(src),
						Meta: map[string]string{
							"kind":   "fail",
							"user":   user,
							"host":   rec.Host,
							"remote": remoteStr,
						},
					})
				}
				if rec.Time.After(cutoff) && !rec.Time.After(now.Add(24*time.Hour)) {
					counts24[src]++
				}
			}
			for src, n := range counts24 {
				if n < 20 {
					continue
				}
				user, host, _ := strings.Cut(src, "@")
				res.Direct = append(res.Direct, model.Finding{
					ID:             "p1.system.logins.bruteforce:" + src,
					Phase:          1,
					Category:       "intrusion",
					Severity:       "high",
					Title:          "Intentos fallidos sospechosos",
					Subject:        src,
					Detail:         fmt.Sprintf("%d intentos fallidos en 24h desde %s para el usuario %s.", n, host, user),
					Evidence:       map[string]any{"check": checkLogins, "change": "bruteforce", "user": user, "host": host, "failures_24h": n, "window_hours": 24},
					Fingerprint:    model.Fingerprint(checkLogins, src, "bruteforce"),
					Recommendation: "Revisar el origen de los intentos fallidos y considerar bloqueo/deshabilitación del acceso remoto.",
					CreatedAt:      now.Format(time.RFC3339),
				})
			}
		}
	}

	sortItems(res.Items)
	return res
}

// runLastCommand devuelve stdout, error, timedOut, disponibleYOK.
func runLastCommand(c *Ctx, ctx context.Context, name string) ([]byte, error, bool, bool) {
	if c.Runner == nil {
		return nil, fmt.Errorf("sin runner"), false, false
	}
	if _, err := c.Runner.LookPath(name); err != nil {
		return nil, err, false, false
	}
	r, err, timedOut := runLastWithFallback(c, ctx, name)
	if err != nil {
		if timedOut || errors.Is(err, context.DeadlineExceeded) {
			return r.Stdout, err, true, false
		}
		return r.Stdout, err, false, false
	}
	if r.ExitCode != 0 && len(strings.TrimSpace(string(r.Stdout))) == 0 && len(strings.TrimSpace(string(r.Stderr))) == 0 {
		return r.Stdout, fmt.Errorf("exit %d", r.ExitCode), false, false
	}
	return r.Stdout, nil, false, true
}

func runLastWithFallback(c *Ctx, ctx context.Context, name string) (guard.Result, error, bool) {
	r, err := guard.RunWithTimeout(ctx, c.Runner, 5*time.Second, name, "-F", "-w", "-n", "50")
	if r.TimedOut || errors.Is(err, context.DeadlineExceeded) {
		return r, err, true
	}
	if err == nil && r.ExitCode == 0 {
		return r, nil, false
	}
	r2, err2 := guard.RunWithTimeout(ctx, c.Runner, 5*time.Second, name, "-w", "-n", "50")
	if r2.TimedOut || errors.Is(err2, context.DeadlineExceeded) {
		return r2, err2, true
	}
	if err2 != nil {
		if err != nil {
			return r2, err, false
		}
		return r2, err2, false
	}
	return r2, nil, false
}

func parseLastOutput(out string, now time.Time) []lastRecord {
	var recs []lastRecord
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		rec, ok := parseLastLine(line, now)
		if ok {
			recs = append(recs, rec)
		}
	}
	return recs
}

func parseLastLine(line string, now time.Time) (lastRecord, bool) {
	trim := strings.TrimSpace(line)
	if trim == "" {
		return lastRecord{}, false
	}
	lower := strings.ToLower(trim)
	for _, pref := range []string{"wtmp begins", "btmp begins", "reboot", "shutdown", "runlevel"} {
		if strings.HasPrefix(lower, pref) {
			return lastRecord{}, false
		}
	}
	fields := strings.Fields(trim)
	if len(fields) < 5 {
		return lastRecord{}, false
	}
	mi := -1
	for i, f := range fields {
		if _, ok := monthNames[f]; ok && i+2 < len(fields) {
			mi = i
			break
		}
	}
	if mi < 2 {
		return lastRecord{}, false
	}
	user := fields[0]
	tty := fields[1]
	host := ""
	if mi >= 4 {
		host = fields[2]
		if host == "-" || host == "..." {
			host = ""
		}
	}
	month := monthNames[fields[mi]]
	day, err := strconv.Atoi(fields[mi+1])
	if err != nil {
		return lastRecord{}, false
	}
	timeStr := fields[mi+2]
	year := 0
	if mi+3 < len(fields) {
		if y, err := strconv.Atoi(fields[mi+3]); err == nil && len(fields[mi+3]) == 4 {
			year = y
		}
	}
	clockParts := strings.Split(timeStr, ":")
	hour, err1 := strconv.Atoi(clockParts[0])
	minute, err2 := 0, error(nil)
	if len(clockParts) > 1 {
		minute, err2 = strconv.Atoi(clockParts[1])
	}
	sec := 0
	var err3 error
	if len(clockParts) > 2 {
		sec, err3 = strconv.Atoi(clockParts[2])
	}
	if err1 != nil || err2 != nil || err3 != nil {
		return lastRecord{}, false
	}
	if year == 0 {
		year = now.Year()
	}
	t := time.Date(year, month, day, hour, minute, sec, 0, now.Location())
	if year == now.Year() && t.After(now.Add(24*time.Hour)) {
		t = time.Date(year-1, month, day, hour, minute, sec, 0, now.Location())
	}
	return lastRecord{User: user, TTY: tty, Host: host, Time: t}, true
}

func isRemoteHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || h == "-" || h == ":0" || h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return false
	}
	if strings.HasPrefix(h, ":") || strings.HasPrefix(h, "tty") || strings.HasPrefix(h, "pts/") {
		return false
	}
	return true
}
