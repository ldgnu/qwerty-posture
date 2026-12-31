package probe

import "github.com/ldgnu/qwerty-posture/internal/model"

const checkSudoers = "files.sudoers"

func Sudoers(c *Ctx) CheckResult {
	col := newFileCollector(checkSudoers)
	col.addFile(c.FS, "/etc/sudoers", true)
	col.addGlob(c.FS, "/etc/sudoers.d/*", true)
	return col.finish()
}

var _ = model.Item{}
