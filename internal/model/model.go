package model

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

const (
	SchemaVersion = 1
	ToolName      = "qwerty-posture"
)

// Item es una entrada del baseline (sólo hashes y metadatos, nunca contenido sensible).
type Item struct {
	Check      string            `json:"check"`
	Key        string            `json:"key"`
	Hash       string            `json:"hash"`
	LineHashes []string          `json:"line_hashes,omitempty"`
	Meta       map[string]string `json:"meta,omitempty"`
	// Lines guarda el texto normalizado actual para calcular previews de diff.
	// No se serializa al baseline.
	Lines []string `json:"-"`
}

type Baseline struct {
	SchemaVersion int    `json:"schema_version"`
	Hostname      string `json:"hostname"`
	Distro        string `json:"distro"`
	CreatedAt     string `json:"created_at"`
	Items         []Item `json:"items"`
}

type Finding struct {
	ID             string         `json:"id"`
	Phase          int            `json:"phase"`
	Category       string         `json:"category"`
	Severity       string         `json:"severity"`
	Title          string         `json:"title"`
	Subject        string         `json:"subject"`
	Detail         string         `json:"detail"`
	Evidence       map[string]any `json:"evidence"`
	Fingerprint    string         `json:"fingerprint"`
	Recommendation string         `json:"recommendation"`
	CreatedAt      string         `json:"created_at"`
}

type Skipped struct {
	Probe  string `json:"probe"`
	Reason string `json:"reason"`
	Path   string `json:"path,omitempty"`
	Note   string `json:"note,omitempty"`
}

type Coverage struct {
	Root       string    `json:"root"`
	Privileged bool      `json:"privileged"`
	Skipped    []Skipped `json:"skipped"`
}

type CheckInfo struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Items  int    `json:"items"`
	Note   string `json:"note"`
}

type Phase struct {
	ID            int         `json:"id"`
	Name          string      `json:"name"`
	Status        string      `json:"status"`
	DurationMS    int64       `json:"duration_ms"`
	FindingsCount int         `json:"findings_count"`
	Checks        []CheckInfo `json:"checks"`
	Warnings      []string    `json:"warnings"`
}

type GLSAInfo struct {
	Status   string   `json:"status"`
	Affected []string `json:"affected"`
	Source   string   `json:"source,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

type DebsecanInfo struct {
	Status       string   `json:"status"`
	Reason       string   `json:"reason,omitempty"`
	Suite        string   `json:"suite,omitempty"`
	Source       string   `json:"source,omitempty"`
	Count        int      `json:"count,omitempty"`
	IgnoredLines int      `json:"ignored_lines,omitempty"`
	Warnings     []string `json:"warnings,omitempty"`
}

type KernelInfo struct {
	Release          string   `json:"release"`
	LocalSource      string   `json:"local_source"`
	CVEs             []string `json:"cves"`
	KEVKernelEntries int      `json:"kev_kernel_entries"`
	KEVKernelCVEs    []string `json:"kev_kernel_cves,omitempty"`
	LatestKEVAdded   string   `json:"latest_kev_date_added,omitempty"`
}

type FeedStatus struct {
	Source    string   `json:"source"`
	AgeHours  float64  `json:"age_hours"`
	Stale     bool     `json:"stale"`
	FetchedAt string   `json:"fetched_at,omitempty"`
	FeedDate  string   `json:"feed_date,omitempty"`
	ScoreDate string   `json:"score_date,omitempty"`
	Warnings  []string `json:"warnings,omitempty"`
}

type FeedsStatus struct {
	KEV  FeedStatus `json:"kev"`
	EPSS FeedStatus `json:"epss"`
}

type IntelInfo struct {
	KEV          bool     `json:"kev"`
	KEVDateAdded string   `json:"kev_date_added,omitempty"`
	Ransomware   bool     `json:"ransomware"`
	EPSS         *float64 `json:"epss,omitempty"`
	Percentile   *float64 `json:"percentile,omitempty"`
}

type Phase2 struct {
	GLSA     GLSAInfo             `json:"glsa"`
	Debsecan DebsecanInfo         `json:"debsecan"`
	Kernel   KernelInfo           `json:"kernel"`
	Feeds    FeedsStatus          `json:"feeds"`
	Intel    map[string]IntelInfo `json:"intel"`
}

type UpdatePackage struct {
	Name      string `json:"name"`
	Current   string `json:"current"`
	Available string `json:"available"`
	Security  bool   `json:"security"`
}

type UpdatePlan struct {
	Manager           string          `json:"manager"`
	SuggestedCommands []string        `json:"suggested_commands"`
	Packages          []UpdatePackage `json:"packages"`
	GLSACommands      []string        `json:"glsa_commands"`
	RebootRequired    bool            `json:"reboot_required"`
	Note              string          `json:"note"`
}

type Summary struct {
	Critical        int  `json:"critical"`
	High            int  `json:"high"`
	Medium          int  `json:"medium"`
	Low             int  `json:"low"`
	Info            int  `json:"info"`
	Phase1Findings  int  `json:"phase1_findings"`
	Phase2Findings  int  `json:"phase2_findings"`
	Phase3Items     int  `json:"phase3_items"`
	Warnings        int  `json:"warnings"`
	Degraded        bool `json:"degraded"`
}

type Waybar struct {
	Text       string  `json:"text"`
	Tooltip    string  `json:"tooltip"`
	Class      string  `json:"class"`
	Alt        string  `json:"alt"`
	Percentage int     `json:"percentage"`
}

type ReportFiles struct {
	JSON     string `json:"json"`
	Markdown string `json:"markdown"`
	Waybar   string `json:"waybar"`
}

type ToolInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type HostInfo struct {
	Hostname      string `json:"hostname"`
	Distro        string `json:"distro"`
	DistroVersion string `json:"distro_version"`
	Kernel        string `json:"kernel"`
	Graphical     bool   `json:"graphical"`
}

type Report struct {
	SchemaVersion int              `json:"schema_version"`
	Tool          ToolInfo         `json:"tool"`
	Host          HostInfo         `json:"host"`
	StartedAt     string           `json:"started_at"`
	FinishedAt    string           `json:"finished_at"`
	DurationMS    int64            `json:"duration_ms"`
	Status        string           `json:"status"`
	ExitCode      int              `json:"exit_code"`
	PhaseOrder    []string         `json:"phase_order"`
	Phases        []Phase          `json:"phases"`
	Findings      []Finding        `json:"findings"`
	Phase2        *Phase2          `json:"phase2,omitempty"`
	UpdatePlan    *UpdatePlan      `json:"update_plan,omitempty"`
	Warnings      []string         `json:"warnings"`
	Coverage      Coverage         `json:"coverage"`
	Summary       Summary          `json:"summary"`
	Waybar        Waybar           `json:"waybar"`
	Files         ReportFiles      `json:"files"`
}

// SeverityRank devuelve un rango numérico mayor para severidades más graves.
func SeverityRank(s string) int {
	switch s {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

// IsAlert indica si una severidad cuenta para exit 1 (info no alerta).
func IsAlert(severity string) bool {
	return severity != "" && severity != "info"
}

// Fingerprint arma un sha256 estable separando las partes con NUL.
func Fingerprint(parts ...string) string {
	h := sha256.New()
	for i, p := range parts {
		if i > 0 {
			h.Write([]byte{0})
		}
		h.Write([]byte(p))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func HashString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// NormalizeKeyTrim normaliza espacios y limpia caracteres de control para previews.
func Preview(s string, max int) string {
	s = strings.ReplaceAll(s, "\t", "\\t")
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.Map(func(r rune) rune {
		if r < 32 {
			return -1
		}
		return r
	}, s)
	if max <= 0 {
		max = 80
	}
	r := []rune(s)
	if len(r) > max {
		return string(r[:max]) + "…"
	}
	return s
}
