package probe

import "github.com/ldgnu/qwerty-posture/internal/model"

const checkCron = "files.cron"

func Cron(c *Ctx) CheckResult {
	col := newFileCollector(checkCron)
	col.addFile(c.FS, "/etc/crontab", true)
	for _, pat := range []string{
		"/etc/cron.d/*",
		"/var/spool/cron/crontabs/*",
		"/var/spool/cron/*",
		"/etc/cron.hourly/*",
		"/etc/cron.daily/*",
		"/etc/cron.weekly/*",
		"/etc/cron.monthly/*",
	} {
		col.addGlob(c.FS, pat, true)
	}
	return col.finish()
}

// ensure model import used (item types in signatures)
var _ = model.Item{}
