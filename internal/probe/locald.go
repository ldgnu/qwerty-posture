package probe

import "github.com/ldgnu/qwerty-posture/internal/model"

const checkLocalD = "files.local_d"

func LocalD(c *Ctx) CheckResult {
	col := newFileCollector(checkLocalD)
	col.addGlob(c.FS, "/etc/local.d/*", true)
	col.addFile(c.FS, "/etc/conf.d/local", true)
	return col.finish()
}

var _ = model.Item{}
