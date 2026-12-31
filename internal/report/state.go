package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/model"
)

const (
	notifyStateSchema = 1
	maxNotifyFP       = 500
	notifyMaxAge      = 90 * 24 * time.Hour
)

type NotifyState struct {
	SchemaVersion int      `json:"schema_version"`
	Hostname      string   `json:"hostname"`
	Fingerprints  []string `json:"fingerprints"`
	UpdatedAt     string   `json:"updated_at"`
}

func NotifyStatePath(cacheDir string) string {
	return filepath.Join(cacheDir, "notify-state.json")
}

func LoadNotifyState(path string) *NotifyState {
	data, err := os.ReadFile(path)
	if err != nil {
		return &NotifyState{SchemaVersion: notifyStateSchema, Fingerprints: []string{}}
	}
	var st NotifyState
	if err := json.Unmarshal(data, &st); err != nil || st.SchemaVersion != notifyStateSchema {
		return &NotifyState{SchemaVersion: notifyStateSchema, Fingerprints: []string{}}
	}
	if st.Fingerprints == nil {
		st.Fingerprints = []string{}
	}
	return &st
}

func SaveNotifyState(path string, st *NotifyState) error {
	if st.SchemaVersion == 0 {
		st.SchemaVersion = notifyStateSchema
	}
	if st.Fingerprints == nil {
		st.Fingerprints = []string{}
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return WriteAtomic(path, data, 0o600)
}

func stateHas(st *NotifyState, fp string) bool {
	for _, x := range st.Fingerprints {
		if x == fp {
			return true
		}
	}
	return false
}

// NewFingerprints devuelve los fingerprints alertables aún no notificados.
func NewFingerprints(st *NotifyState, findings []model.Finding) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range findings {
		if !model.IsAlert(f.Severity) || f.Fingerprint == "" {
			continue
		}
		if seen[f.Fingerprint] || stateHas(st, f.Fingerprint) {
			continue
		}
		seen[f.Fingerprint] = true
		out = append(out, f.Fingerprint)
	}
	return out
}

// UpdateNotifyState agrega fingerprints y purga vejez/exceso.
func UpdateNotifyState(st *NotifyState, hostname string, fps []string, now time.Time) *NotifyState {
	if st == nil {
		st = &NotifyState{}
	}
	if st.UpdatedAt != "" {
		if t, err := time.Parse(time.RFC3339, st.UpdatedAt); err == nil && now.Sub(t) > notifyMaxAge {
			st.Fingerprints = []string{}
		}
	}
	existing := map[string]bool{}
	for _, x := range st.Fingerprints {
		existing[x] = true
	}
	for _, fp := range fps {
		if !existing[fp] {
			st.Fingerprints = append(st.Fingerprints, fp)
			existing[fp] = true
		}
	}
	if len(st.Fingerprints) > maxNotifyFP {
		st.Fingerprints = st.Fingerprints[len(st.Fingerprints)-maxNotifyFP:]
	}
	st.SchemaVersion = notifyStateSchema
	st.Hostname = hostname
	st.UpdatedAt = now.Format(time.RFC3339)
	return st
}
