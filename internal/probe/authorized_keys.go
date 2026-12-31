package probe

import (
	"fmt"
	"os"
	"strings"

	"github.com/ldgnu/qwerty-posture/internal/model"
)

const checkAuthorizedKeys = "files.authorized_keys"

func AuthorizedKeys(c *Ctx) CheckResult {
	res := NewResult(checkAuthorizedKeys)
	seen := map[string]bool{}
	patterns := []string{
		"/root/.ssh/authorized_keys",
		"/root/.ssh/authorized_keys2",
		"/home/*/.ssh/authorized_keys",
		"/home/*/.ssh/authorized_keys2",
		"/etc/skel/.ssh/authorized_keys",
		"/etc/skel/.ssh/authorized_keys2",
	}
	if c.Home != "" && !strings.HasPrefix(c.Home, "/home/") {
		patterns = append(patterns,
			c.Home+"/.ssh/authorized_keys",
			c.Home+"/.ssh/authorized_keys2",
		)
	}
	var files []string
	for _, p := range patterns {
		if strings.ContainsAny(p, "*?[") {
			matches, status, err := globLogical(c.FS, p)
			if status == StatusPermissionDenied {
				res.AddSkipped(StatusPermissionDenied, p, fmt.Sprint(err))
				res.AddWarning(fmt.Sprintf("%s: permiso denegado en %s", checkAuthorizedKeys, p))
				continue
			}
			for _, m := range matches {
				files = append(files, m)
			}
		} else {
			files = append(files, p)
		}
	}
	for _, f := range files {
		if seen[f] {
			continue
		}
		seen[f] = true
		readAuthorizedFile(c, f, &res)
	}
	sortItems(res.Items)
	return res
}

func readAuthorizedFile(c *Ctx, logicalPath string, res *CheckResult) {
	lst, err := c.FS.Lstat(logicalPath)
	if err != nil {
		if os.IsPermission(err) {
			res.AddSkipped(StatusPermissionDenied, logicalPath, "")
			res.AddWarning(fmt.Sprintf("%s: permiso denegado en %s", checkAuthorizedKeys, logicalPath))
		}
		return
	}
	st, err := c.FS.Stat(logicalPath)
	if err != nil {
		if os.IsPermission(err) {
			res.AddSkipped(StatusPermissionDenied, logicalPath, "")
			res.AddWarning(fmt.Sprintf("%s: permiso denegado en %s", checkAuthorizedKeys, logicalPath))
		}
		return
	}
	if st.IsDir() {
		return
	}
	data, err := c.FS.ReadFile(logicalPath)
	if err != nil {
		if os.IsPermission(err) {
			res.AddSkipped(StatusPermissionDenied, logicalPath, "")
			res.AddWarning(fmt.Sprintf("%s: permiso denegado en %s", checkAuthorizedKeys, logicalPath))
		} else if !os.IsNotExist(err) {
			res.AddWarning(fmt.Sprintf("%s: no pude leer %s: %v", checkAuthorizedKeys, logicalPath, err))
		}
		return
	}
	_ = lst
	mode := fmt.Sprintf("%04o", st.Mode().Perm())
	size := fmt.Sprint(len(data))
	lines, _ := NormalizeLines(data, true)
	seenLines := map[string]bool{}
	for _, raw := range lines {
		norm := strings.TrimSpace(raw)
		if norm == "" || strings.HasPrefix(norm, "#") {
			continue
		}
		lh := model.HashString(norm)
		key := logicalPath + "#" + lh
		if seenLines[key] {
			res.AddWarning(fmt.Sprintf("%s: línea duplicada en %s", checkAuthorizedKeys, logicalPath))
			continue
		}
		seenLines[key] = true
		meta := map[string]string{
			"path": logicalPath,
			"mode": mode,
			"size": size,
		}
		keyType, keyFP, comment := parseAuthorizedLine(norm)
		if keyType != "" {
			meta["key_type"] = keyType
		}
		if keyFP != "" {
			meta["key_fp"] = keyFP
		}
		if comment != "" {
			meta["comment"] = comment
		}
		res.Items = append(res.Items, model.Item{
			Check: checkAuthorizedKeys,
			Key:   key,
			Hash:  lh,
			Meta:  meta,
			Lines: []string{norm},
		})
	}
}

// parseAuthorizedLine extrae tipo, fingerprint corto de la clave y comment truncado.
// Nunca devuelve la clave base64 completa.
func parseAuthorizedLine(line string) (keyType, keyFP, comment string) {
	fields := strings.Fields(line)
	for i, f := range fields {
		if strings.HasPrefix(f, "ssh-") || strings.HasPrefix(f, "ecdsa-") || strings.HasPrefix(f, "sk-ssh-") || strings.HasPrefix(f, "sk-ecdsa-") {
			keyType = f
			if i+1 < len(fields) {
				fp := model.HashString(fields[i+1])
				if len(fp) > 23 {
					fp = fp[:23]
				}
				keyFP = fp
				if i+2 < len(fields) {
					c := strings.Join(fields[i+2:], " ")
					if len([]rune(c)) > 40 {
						c = string([]rune(c)[:40])
					}
					comment = c
				}
			}
			break
		}
	}
	return
}
