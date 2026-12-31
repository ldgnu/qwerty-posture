package guard

import (
	"os"
	"path/filepath"
	"strings"
)

// EmergeActive busca procesos emerge/ebuild en procDir y locks de portage.
// procDir y lockPath son paths reales (el llamador los resuelve con RootFS.Join).
func EmergeActive(procDir, lockPath string) (bool, []string) {
	return emergeActive(procDir, []string{lockPath})
}

func emergeActive(procDir string, lockPaths []string) (bool, []string) {
	var reasons []string
	entries, err := os.ReadDir(procDir)
	if err == nil {
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			name := ent.Name()
			if _, err := os.Stat(filepath.Join(procDir, name, "comm")); err != nil {
				continue
			}
			comm, err := os.ReadFile(filepath.Join(procDir, name, "comm"))
			if err != nil {
				continue
			}
			cmd := strings.TrimSpace(string(comm))
			if cmd == "emerge" || cmd == "ebuild" || strings.HasPrefix(cmd, "emerge-") {
				reasons = append(reasons, "proceso "+cmd+" (pid "+name+")")
			}
		}
	}
	for _, lp := range lockPaths {
		if lp == "" {
			continue
		}
		if _, err := os.Lstat(lp); err == nil {
			reasons = append(reasons, "lock "+lp)
		}
	}
	return len(reasons) > 0, reasons
}
