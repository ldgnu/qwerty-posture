package probe

import (
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/ldgnu/qwerty-posture/internal/env"
	"github.com/ldgnu/qwerty-posture/internal/model"
)

const checkSystemd = "system.systemd_units"

func SystemdUnits(c *Ctx) CheckResult {
	res := NewResult(checkSystemd)
	if c.Distro != env.DistroDebian && c.Distro != env.DistroUbuntu {
		res.Status = StatusSkipped
		res.Note = "not_debian"
		res.AddSkipped("not_debian", "", "sólo Debian/Ubuntu")
		return res
	}
	bases := []string{
		"/etc/systemd/system",
		c.Home + "/.config/systemd/user",
		"/etc/systemd/user",
	}
	var foundBases []string
	for _, b := range bases {
		if b == "" {
			continue
		}
		st, err := c.FS.Stat(b)
		if err != nil {
			continue
		}
		if st.IsDir() {
			foundBases = append(foundBases, b)
		}
	}
	if len(foundBases) == 0 {
		res.Status = StatusSkipped
		res.Note = "sin directorios systemd"
		res.AddSkipped("absent", "/etc/systemd/system", "")
		return res
	}
	for _, base := range foundBases {
		walkSystemd(c, base, 0, &res)
	}
	sortItems(res.Items)
	return res
}

func walkSystemd(c *Ctx, dir string, depth int, res *CheckResult) {
	if depth >= 4 {
		return
	}
	entries, err := c.FS.ReadDir(dir)
	if err != nil {
		if isPermission(err) {
			res.AddSkipped(StatusPermissionDenied, dir, "")
			res.AddWarning(fmt.Sprintf("%s: permiso denegado en %s", checkSystemd, dir))
		} else if !isNotExist(err) {
			res.AddWarning(fmt.Sprintf("%s: no pude leer %s: %v", checkSystemd, dir, err))
		}
		return
	}
	for _, ent := range entries {
		name := ent.Name()
		if name == ".gitkeep" {
			continue
		}
		logical := path.Join(dir, name)
		lst, err := c.FS.Lstat(logical)
		if err != nil {
			continue
		}
		mode := lst.Mode()
		key := "unit:" + strings.TrimPrefix(logical, "/")
		if mode&os.ModeSymlink != 0 {
			target, err := c.FS.Readlink(logical)
			if err != nil {
				if isPermission(err) {
					res.AddSkipped(StatusPermissionDenied, logical, "")
					res.AddWarning(fmt.Sprintf("%s: permiso denegado en %s", checkSystemd, logical))
				}
				continue
			}
			res.Items = append(res.Items, model.Item{
				Check: checkSystemd,
				Key:   key,
				Hash:  model.HashString("symlink:" + target),
				Meta: map[string]string{
					"kind":   "symlink",
					"target": target,
					"path":   logical,
				},
			})
			continue
		}
		if ent.IsDir() {
			walkSystemd(c, logical, depth+1, res)
			continue
		}
		if !mode.IsRegular() {
			continue
		}
		item, status, err := ProbeTextFile(c.FS, logical, checkSystemd, true)
		if status == StatusOK {
			item.Key = key
			item.Meta["kind"] = "file"
			item.Meta["path"] = logical
			res.Items = append(res.Items, item)
		} else if status == StatusPermissionDenied {
			res.AddSkipped(StatusPermissionDenied, logical, "")
			res.AddWarning(fmt.Sprintf("%s: permiso denegado en %s", checkSystemd, logical))
		} else if status == StatusError && err != nil {
			res.AddWarning(fmt.Sprintf("%s: %v", checkSystemd, err))
		}
	}
}
