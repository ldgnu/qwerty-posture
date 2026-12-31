package cli_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ldgnu/qwerty-posture/internal/guard"
	"github.com/ldgnu/qwerty-posture/internal/testutil"
)

// TestAuditCommandAllowlist verifica que sólo guard/proc.go invoca exec.Command
// y que la allowlist no contiene binarios prohibidos/mutantes.
func TestAuditCommandAllowlist(t *testing.T) {
	internal := filepath.Join(testutil.RepoRoot(), "internal")
	err := filepath.WalkDir(internal, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		src := string(data)
		if strings.Contains(src, "exec.Command(") || strings.Contains(src, "exec.CommandContext(") {
			rel, _ := filepath.Rel(internal, path)
			if filepath.ToSlash(rel) != "guard/proc.go" {
				t.Errorf("exec.Command usado fuera de guard/proc.go: %s", rel)
			}
		}
		if strings.Contains(src, "os.WriteFile(") {
			rel, _ := filepath.Rel(internal, path)
			t.Errorf("os.WriteFile en producción (usar escritura atómica): %s", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	forbidden := []string{"emerge", "apt-get", "aptitude", "systemctl", "sh", "bash", "sudo"}
	for _, f := range forbidden {
		if guard.Allowlist[f] {
			t.Errorf("allowlist contiene binario prohibido: %s", f)
		}
	}
	for _, allowed := range []string{"equery", "glsa-check", "debsecan", "apt", "last", "lastb", "ionice", "notify-send", "vulnfox"} {
		if !guard.Allowlist[allowed] {
			t.Errorf("falta permitido en allowlist: %s", allowed)
		}
	}
	// chequeo explícito de rechazo
	if guard.IsAllowed("emerge") || guard.IsAllowed("sh") || guard.IsAllowed("systemctl") {
		t.Fatal("IsAllowed aceptó binario prohibido")
	}
}
