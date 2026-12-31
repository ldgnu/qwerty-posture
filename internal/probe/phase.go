package probe

import (
	"context"
	"fmt"

	"github.com/ldgnu/qwerty-posture/internal/model"
)

type ProbeDef struct {
	ID string
	Fn Probe
}

// Catalog mantiene el orden estable de los checks de fase 1.
var Catalog = []ProbeDef{
	{"files.authorized_keys", AuthorizedKeys},
	{"files.cron", Cron},
	{"files.local_d", LocalD},
	{"files.sway_autostart", SwayAutostart},
	{"files.sudoers", Sudoers},
	{"files.ld_preload", LDPreload},
	{"system.users", Users},
	{"system.modules", Modules},
	{"system.systemd_units", SystemdUnits},
	{"gentoo.equery", Equery},
	{"system.logins", Logins},
}

// RunAll ejecuta los probes de fase 1 secuencialmente y deduplica items por key.
func RunAll(ctx context.Context, c *Ctx) []CheckResult {
	c.Context = ctx
	out := make([]CheckResult, 0, len(Catalog))
	for _, def := range Catalog {
		if ctx != nil && ctx.Err() != nil {
			res := NewResult(def.ID)
			res.Status = StatusSkipped
			res.Note = "timeout de fase"
			res.AddSkipped(StatusTimeout, "", "presupuesto de fase agotado")
			res.AddWarning(fmt.Sprintf("%s: omitido por timeout de fase", def.ID))
			out = append(out, res)
			continue
		}
		res := def.Fn(c)
		res.Check = def.ID
		if res.Status == "" {
			res.Status = StatusOK
		}
		if res.Items == nil {
			res.Items = []model.Item{}
		}
		res = dedupeItems(res)
		out = append(out, res)
	}
	return out
}

func dedupeItems(res CheckResult) CheckResult {
	seen := map[string]bool{}
	items := make([]model.Item, 0, len(res.Items))
	for _, it := range res.Items {
		if seen[it.Key] {
			res.AddWarning(fmt.Sprintf("%s: item duplicado %s; conservo el primero", res.Check, it.Key))
			continue
		}
		seen[it.Key] = true
		if it.Check == "" {
			it.Check = res.Check
		}
		items = append(items, it)
	}
	res.Items = items
	return res
}
