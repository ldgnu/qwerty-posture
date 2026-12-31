package vuln

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/guard"
)

type APTPackage struct {
	Name       string
	Suite      string
	NewVersion string
	Arch       string
	OldVersion string
	Security   bool
}

func ParseAptUpgradable(data []byte) []APTPackage {
	var out []APTPackage
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "Listing") || strings.HasPrefix(line, "WARNING") || strings.HasPrefix(line, "N:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		nameSuite := strings.SplitN(fields[0], "/", 2)
		if len(nameSuite) != 2 {
			continue
		}
		pkg := APTPackage{
			Name:       nameSuite[0],
			Suite:      nameSuite[1],
			NewVersion: fields[1],
			Arch:       fields[2],
			Security:   strings.Contains(strings.ToLower(nameSuite[1]), "security"),
		}
		// Buscar "[upgradable from: oldver]" o "upgradable from: oldver".
		for i := 0; i < len(fields); i++ {
			if fields[i] == "from:" && i+1 < len(fields) {
				pkg.OldVersion = strings.Trim(fields[i+1], "[]()")
				break
			}
			if strings.HasPrefix(fields[i], "from:") {
				pkg.OldVersion = strings.Trim(strings.TrimPrefix(fields[i], "from:"), "[]()")
				break
			}
		}
		out = append(out, pkg)
	}
	return out
}

// RunApt ejecuta `apt list --upgradable` (read-only, timeout 15s).
func RunApt(ctx context.Context, runner guard.Runner) ([]APTPackage, []string, bool) {
	var warnings []string
	if runner == nil {
		return nil, []string{"apt: sin runner"}, false
	}
	if _, err := runner.LookPath("apt"); err != nil {
		return nil, []string{"apt no disponible; sin plan de upgrades"}, false
	}
	res, err := guard.RunWithTimeout(ctx, runner, 15*time.Second, "apt", "list", "--upgradable")
	if res.TimedOut || errors.Is(err, context.DeadlineExceeded) {
		return nil, []string{"apt: timeout en apt list --upgradable"}, false
	}
	if err != nil {
		return nil, []string{fmt.Sprintf("apt: falló apt list --upgradable: %v", err)}, false
	}
	if res.ExitCode != 0 && len(strings.TrimSpace(string(res.Stdout))) == 0 {
		return nil, []string{fmt.Sprintf("apt: apt list --upgradable exit %d", res.ExitCode)}, false
	}
	pkgs := ParseAptUpgradable(res.Stdout)
	return pkgs, warnings, true
}
