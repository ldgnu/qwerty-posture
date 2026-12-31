package probe

import (
	"fmt"
	"sort"
	"strings"

	"github.com/ldgnu/qwerty-posture/internal/model"
)

const checkModules = "system.modules"

func Modules(c *Ctx) CheckResult {
	res := NewResult(checkModules)
	const p = "/proc/modules"
	data, err := c.FS.ReadFile(p)
	if err != nil {
		if isPermission(err) {
			res.Status = StatusSkipped
			res.AddSkipped(StatusPermissionDenied, p, "")
			res.AddWarning(fmt.Sprintf("%s: permiso denegado en %s", checkModules, p))
		} else if isNotExist(err) {
			res.Status = StatusSkipped
			res.Note = "/proc/modules ausente"
			res.AddSkipped("absent", p, "")
		} else {
			res.Status = StatusError
			res.AddWarning(fmt.Sprintf("%s: %v", checkModules, err))
		}
		return res
	}
	set := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		set[fields[0]] = true
	}
	names := make([]string, 0, len(set))
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		res.Items = append(res.Items, model.Item{
			Check: checkModules,
			Key:   "mod:" + n,
			Hash:  model.HashString(n),
			Meta:  map[string]string{"module": n},
		})
	}
	return res
}
