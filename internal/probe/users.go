package probe

import (
	"fmt"
	"strings"

	"github.com/ldgnu/qwerty-posture/internal/model"
)

const checkUsers = "system.users"

var noLoginShells = map[string]bool{
	"":                true,
	"/sbin/nologin":   true,
	"/usr/sbin/nologin": true,
	"/bin/false":      true,
	"/usr/bin/false":  true,
	"/sbin/shutdown":  true,
	"/sbin/halt":      true,
	"/bin/sync":       true,
}

func HasLoginShell(shell string) bool {
	return !noLoginShells[strings.TrimSpace(shell)]
}

func Users(c *Ctx) CheckResult {
	res := NewResult(checkUsers)
	const p = "/etc/passwd"
	data, err := c.FS.ReadFile(p)
	if err != nil {
		if isPermission(err) {
			res.Status = StatusPermissionDenied
			res.AddSkipped(StatusPermissionDenied, p, "")
			res.AddWarning(fmt.Sprintf("%s: permiso denegado en %s", checkUsers, p))
		} else if isNotExist(err) {
			res.Status = StatusSkipped
			res.Note = "sin /etc/passwd"
			res.AddSkipped("absent", p, "")
		} else {
			res.Status = StatusError
			res.AddWarning(fmt.Sprintf("%s: %v", checkUsers, err))
		}
		return res
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}
		name := parts[0]
		if name == "" || seen[name] {
			if seen[name] {
				res.AddWarning(fmt.Sprintf("%s: usuario duplicado %s", checkUsers, name))
			}
			continue
		}
		seen[name] = true
		uid, gid, home, shell := parts[2], parts[3], parts[5], parts[6]
		login := "false"
		if HasLoginShell(shell) {
			login = "true"
		}
		hashInput := strings.Join([]string{uid, gid, home, shell}, ":")
		res.Items = append(res.Items, model.Item{
			Check: checkUsers,
			Key:   "user:" + name,
			Hash:  model.HashString(hashInput),
			Meta: map[string]string{
				"uid":    uid,
				"gid":    gid,
				"shell":  shell,
				"home":   home,
				"login":  login,
				"name":   name,
			},
		})
	}
	sortItems(res.Items)
	return res
}
