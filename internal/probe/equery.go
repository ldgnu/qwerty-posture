package probe

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/env"
	"github.com/ldgnu/qwerty-posture/internal/guard"
	"github.com/ldgnu/qwerty-posture/internal/model"
)

const checkEquery = "gentoo.equery"

var (
	ansiRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)
	// Acepta el formato viejo ("has incorrect MD5 checksum|mtime") y el de
	// gentoolkit actual ("has incorrect MD5sum", "has wrong mtime (is ..., should be ...)").
	equeryMismatch = regexp.MustCompile(`^\s*!!!\s+(\S+)\s+has\s+(.+)$`)
)

func Equery(c *Ctx) CheckResult {
	res := NewResult(checkEquery)
	if c.Distro != env.DistroGentoo {
		res.Status = StatusSkipped
		res.Note = "not_gentoo"
		res.AddSkipped("not_gentoo", "", "sólo Gentoo")
		return res
	}
	if c.Runner == nil {
		res.Status = StatusSkipped
		res.Note = "sin runner"
		return res
	}
	if _, err := c.Runner.LookPath("equery"); err != nil {
		res.Status = StatusSkipped
		res.Note = "equery no disponible"
		res.AddSkipped("not_found", "", "equery")
		res.AddWarning("gentoo.equery: equery no disponible; chequeo de paquetes omitido")
		return res
	}
	if c.EmergeActive {
		res.Status = StatusSkipped
		res.Note = "emerge en curso"
		res.AddSkipped("emerge_running", "", "")
		res.AddWarning("emerge en curso: chequeo de paquetes diferido")
		return res
	}

	ctx := c.Context
	if ctx == nil {
		ctx = context.Background()
	}
	// gentoolkit 0.3+ exige el patrón posicional '*' para listar todo;
	// sin él devuelve exit 2 ("Use '*' to check all installed packages").
	listRes, err := guard.RunWithTimeout(ctx, c.Runner, 10*time.Second, "equery", "list", "-i", "-F", "$category/$name", "*")
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || listRes.TimedOut {
			res.Status = StatusTimeout
			res.Note = "timeout equery list"
			res.AddWarning("gentoo.equery: timeout en equery list")
			return res
		}
		res.Status = StatusError
		res.Note = err.Error()
		res.AddWarning(fmt.Sprintf("gentoo.equery: falló equery list: %v", err))
		return res
	}
	if listRes.ExitCode != 0 {
		res.Status = StatusError
		res.Note = fmt.Sprintf("equery list exit %d", listRes.ExitCode)
		res.AddWarning(fmt.Sprintf("gentoo.equery: equery list salió con código %d", listRes.ExitCode))
		return res
	}
	var specs []string
	seenSpec := map[string]bool{}
	for _, line := range strings.Split(ansiRe.ReplaceAllString(string(listRes.Stdout), ""), "\n") {
		s := strings.TrimSpace(line)
		s = strings.TrimPrefix(s, "[I] ")
		s = strings.TrimSpace(s)
		if s == "" || strings.HasPrefix(s, "*") || strings.HasPrefix(s, "#") {
			continue
		}
		if !strings.Contains(s, "/") || strings.ContainsAny(s, " \t") {
			continue
		}
		if !seenSpec[s] {
			seenSpec[s] = true
			specs = append(specs, s)
		}
	}
	if len(specs) == 0 {
		res.Note = "sin paquetes"
		res.Status = StatusOK
		return res
	}
	sort.Strings(specs)

	timeout := c.EqueryTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	checkCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	mismatches := map[string]string{}
	const chunkSize = 150
	for i := 0; i < len(specs); i += chunkSize {
		end := i + chunkSize
		if end > len(specs) {
			end = len(specs)
		}
		// gentoolkit actual no reconoce -q (exit 2); invocamos check sin flags.
		args := append([]string{"check"}, specs[i:end]...)
		cr, err := c.Runner.Run(checkCtx, "equery", args...)
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(checkCtx.Err(), context.DeadlineExceeded) || cr.TimedOut {
				res.Status = StatusTimeout
				res.Note = "timeout equery check"
				res.AddWarning(fmt.Sprintf("gentoo.equery: timeout en equery check (%s)", timeout))
				return res
			}
			res.AddWarning(fmt.Sprintf("gentoo.equery: error en chunk de equery check: %v", err))
			break
		}
		if cr.TimedOut || errors.Is(checkCtx.Err(), context.DeadlineExceeded) {
			res.Status = StatusTimeout
			res.Note = "timeout equery check"
			res.AddWarning(fmt.Sprintf("gentoo.equery: timeout en equery check (%s)", timeout))
			return res
		}
		parseEqueryCheck(string(cr.Stdout)+"\n"+string(cr.Stderr), mismatches)
		if cr.ExitCode != 0 {
			res.AddWarning(fmt.Sprintf("gentoo.equery: equery check exit %d", cr.ExitCode))
		}
	}
	paths := make([]string, 0, len(mismatches))
	for p := range mismatches {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		reason := mismatches[p]
		res.Items = append(res.Items, model.Item{
			Check: checkEquery,
			Key:   "eq:" + p,
			Hash:  model.HashString(reason),
			Meta: map[string]string{
				"path":   p,
				"reason": reason,
			},
		})
	}
	return res
}

func parseEqueryCheck(out string, dst map[string]string) {
	clean := ansiRe.ReplaceAllString(out, "")
	for _, line := range strings.Split(clean, "\n") {
		line = strings.TrimRight(line, "\r")
		m := equeryMismatch.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		p := m[1]
		detail := strings.ToLower(m[2])
		reason := ""
		switch {
		case strings.Contains(detail, "md5") || strings.Contains(detail, "checksum"):
			reason = "checksum"
		case strings.Contains(detail, "mtime"):
			reason = "mtime"
		default:
			continue
		}
		if old, ok := dst[p]; ok && old == "checksum" {
			continue
		}
		dst[p] = reason
	}
}
