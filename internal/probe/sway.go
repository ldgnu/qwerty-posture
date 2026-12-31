package probe

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/ldgnu/qwerty-posture/internal/model"
)

const (
	checkSway    = "files.sway_autostart"
	maxSwayFiles = 64
	maxSwayBytes = 1024 * 1024
)

var (
	swayIncludeRe = regexp.MustCompile(`^\s*include\s+(.+?)\s*$`)
	swayExecRe    = regexp.MustCompile(`^\s*(?:exec|exec_always)\s+(.+)$`)
	swayBindsymRe = regexp.MustCompile(`^\s*bindsym\s+.*\bexec\s+(.+)$`)
)

func SwayAutostart(c *Ctx) CheckResult {
	res := NewResult(checkSway)
	visited := map[string]bool{}
	seenExec := map[string]bool{}
	queue := []string{}
	addCandidate := func(p string) {
		if p != "" && !visited[p] {
			queue = append(queue, p)
		}
	}
	initial := []string{
		path.Join(c.Home, ".config/sway/config"),
		path.Join(c.Home, ".config/sway/autostart"),
		"/etc/sway/config",
	}
	for _, p := range initial {
		addCandidate(p)
	}
	// globs iniciales
	for _, pat := range []string{
		path.Join(c.Home, ".config/sway/config.d/*"),
		path.Join(c.Home, ".config/sway/autostart*"),
		"/etc/sway/config.d/*",
	} {
		matches, status, err := globLogical(c.FS, pat)
		if status == StatusPermissionDenied {
			res.AddSkipped(StatusPermissionDenied, pat, fmt.Sprint(err))
			res.AddWarning(fmt.Sprintf("%s: permiso denegado en %s", checkSway, pat))
			continue
		}
		for _, m := range matches {
			addCandidate(m)
		}
	}

	processFile := func(p string) {
		if visited[p] {
			return
		}
		if len(visited) >= maxSwayFiles {
			res.AddWarning(fmt.Sprintf("%s: límite de %d archivos alcanzado; incluyo sólo los primeros", checkSway, maxSwayFiles))
			return
		}
		visited[p] = true
		st, err := c.FS.Stat(p)
		if err != nil {
			if isPermission(err) {
				res.AddSkipped(StatusPermissionDenied, p, "")
				res.AddWarning(fmt.Sprintf("%s: permiso denegado en %s", checkSway, p))
			}
			return
		}
		if st.IsDir() {
			return
		}
		if st.Size() > maxSwayBytes {
			res.AddWarning(fmt.Sprintf("%s: %s supera %d bytes; lo omito", checkSway, p, maxSwayBytes))
			return
		}
		item, status, err := ProbeTextFile(c.FS, p, checkSway, true)
		if status != StatusOK {
			if status == StatusPermissionDenied {
				res.AddSkipped(StatusPermissionDenied, p, "")
				res.AddWarning(fmt.Sprintf("%s: permiso denegado en %s", checkSway, p))
			} else if status == StatusError && err != nil {
				res.AddWarning(fmt.Sprintf("%s: %v", checkSway, err))
			}
			return
		}
		res.Items = append(res.Items, item)
		for _, line := range item.Lines {
			if m := swayIncludeRe.FindStringSubmatch(line); m != nil {
				inc := strings.TrimSpace(m[1])
				inc = strings.Trim(inc, `"'`)
				if inc == "" {
					continue
				}
				if strings.HasPrefix(inc, "~/") {
					inc = path.Join(c.Home, strings.TrimPrefix(inc, "~/"))
				} else if !strings.HasPrefix(inc, "/") {
					inc = path.Join(path.Dir(p), inc)
				}
				if strings.ContainsAny(inc, "*?[") {
					matches, status, err := globLogical(c.FS, inc)
					if status == StatusPermissionDenied {
						res.AddSkipped(StatusPermissionDenied, inc, fmt.Sprint(err))
						continue
					}
					for _, mm := range matches {
						if !visited[mm] {
							queue = append(queue, mm)
						}
					}
				} else if !visited[inc] {
					queue = append(queue, inc)
				}
			}
			if m := swayExecRe.FindStringSubmatch(line); m != nil {
				addSwayExec(&res, p, line, seenExec)
			} else if m := swayBindsymRe.FindStringSubmatch(line); m != nil {
				addSwayExec(&res, p, line, seenExec)
			}
		}
	}

	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		processFile(p)
		if len(visited) >= maxSwayFiles && len(queue) > 0 {
			res.AddWarning(fmt.Sprintf("%s: límite de %d archivos alcanzado; quedan %d pendientes", checkSway, maxSwayFiles, len(queue)))
			break
		}
	}
	sortItems(res.Items)
	if len(res.Items) == 0 {
		res.Note = "no paths"
	}
	return res
}

func addSwayExec(res *CheckResult, file, line string, seen map[string]bool) {
	norm := strings.TrimSpace(line)
	lh := model.HashString(norm)
	key := "sway.exec:" + lh
	if seen[key] {
		return
	}
	seen[key] = true
	res.Items = append(res.Items, model.Item{
		Check: checkSway,
		Key:   key,
		Hash:  lh,
		Meta: map[string]string{
			"path":    file,
			"kind":    "exec",
			"preview": model.Preview(norm, 80),
		},
		Lines: []string{norm},
	})
}
