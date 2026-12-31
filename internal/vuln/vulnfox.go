package vuln

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/guard"
)

type CVEIntel struct {
	Severity string   `json:"severity,omitempty"`
	Summary  string   `json:"summary,omitempty"`
	EPSS     *float64 `json:"epss,omitempty"`
	KEV      *bool    `json:"kev,omitempty"`
}

type Enricher interface {
	Enrich(ctx context.Context, cves []string) (map[string]CVEIntel, error)
}

// VulnFox es el adaptador opcional; sólo se usa si VULNFOX_KEY y el binario existen.
type VulnFox struct {
	Runner  guard.Runner
	Timeout time.Duration
	Args    []string
}

func (v *VulnFox) Available() bool {
	if os.Getenv("VULNFOX_KEY") == "" {
		return false
	}
	if v == nil || v.Runner == nil {
		return false
	}
	_, err := v.Runner.LookPath("vulnfox")
	return err == nil
}

func (v *VulnFox) Enrich(ctx context.Context, cves []string) (map[string]CVEIntel, error) {
	if len(cves) == 0 {
		return map[string]CVEIntel{}, nil
	}
	args := append([]string{}, v.Args...)
	if len(args) == 0 {
		args = []string{"enrich", "--json"}
	}
	args = append(args, cves...)
	timeout := v.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	res, err := guard.RunWithTimeout(ctx, v.Runner, timeout, "vulnfox", args...)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || res.TimedOut {
			return nil, errors.New("timeout")
		}
		return nil, fmt.Errorf("ejecución fallida")
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("exit %d", res.ExitCode)
	}
	return parseVulnFoxJSON(res.Stdout)
}

func parseVulnFoxJSON(data []byte) (map[string]CVEIntel, error) {
	trimmed := string(data)
	if len(trimmed) == 0 {
		return nil, errors.New("salida vacía")
	}
	// Formato directo: {"CVE-...": {...}}
	out := map[string]CVEIntel{}
	if err := json.Unmarshal(data, &out); err == nil && len(out) > 0 {
		return out, nil
	}
	// Formato envuelto: {"results": {"CVE-...": {...}}}
	var wrapped struct {
		Results map[string]CVEIntel `json:"results"`
	}
	if err := json.Unmarshal(data, &wrapped); err == nil && wrapped.Results != nil {
		return wrapped.Results, nil
	}
	return nil, errors.New("JSON de vulnfox inválido")
}
