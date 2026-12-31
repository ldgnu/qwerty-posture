package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/model"
)

type Input struct {
	Version       string
	Hostname      string
	Distro        string
	DistroVersion string
	Kernel        string
	Graphical     bool
	Started       time.Time
	Finished      time.Time
	Phases        []model.Phase
	Findings      []model.Finding
	Phase2        *model.Phase2
	UpdatePlan    *model.UpdatePlan
	Warnings      []string
	Coverage      model.Coverage
	Files         model.ReportFiles
}

// Build arma el Report final, summary, status, exit_code y waybar.
func Build(in Input) model.Report {
	version := in.Version
	if version == "" {
		version = "0.1.0"
	}
	phases := in.Phases
	if phases == nil {
		phases = []model.Phase{}
	}
	for i := range phases {
		if phases[i].Checks == nil {
			phases[i].Checks = []model.CheckInfo{}
		}
		if phases[i].Warnings == nil {
			phases[i].Warnings = []string{}
		}
	}
	findings := in.Findings
	if findings == nil {
		findings = []model.Finding{}
	}
	// Orden estable por fase ascendente; preserva el orden interno de cada fase.
	sort.SliceStable(findings, func(i, j int) bool { return findings[i].Phase < findings[j].Phase })
	warnings := in.Warnings
	if warnings == nil {
		warnings = []string{}
	}
	if in.Coverage.Skipped == nil {
		in.Coverage.Skipped = []model.Skipped{}
	}
	finished := in.Finished
	if finished.IsZero() {
		finished = in.Started
	}
	duration := int64(0)
	if !in.Started.IsZero() && !finished.IsZero() {
		d := finished.Sub(in.Started)
		if d > 0 {
			duration = d.Milliseconds()
		}
	}
	exit := 0
	hasAlert := false
	sum := model.Summary{}
	for _, f := range findings {
		switch f.Severity {
		case "critical":
			sum.Critical++
		case "high":
			sum.High++
		case "medium":
			sum.Medium++
		case "low":
			sum.Low++
		case "info":
			sum.Info++
		}
		if f.Phase == 1 {
			sum.Phase1Findings++
		}
		if f.Phase == 2 {
			sum.Phase2Findings++
		}
		if model.IsAlert(f.Severity) {
			hasAlert = true
		}
	}
	if hasAlert {
		exit = 1
	}
	if in.UpdatePlan != nil {
		sum.Phase3Items = len(in.UpdatePlan.Packages)
	}
	sum.Warnings = len(warnings)
	degraded := len(warnings) > 0
	for _, p := range phases {
		if p.Status != "ok" && p.Status != "" {
			degraded = true
		}
	}
	if len(in.Coverage.Skipped) > 0 {
		degraded = true
	}
	sum.Degraded = degraded

	status := "ok"
	if hasAlert {
		status = "findings"
	} else if degraded {
		status = "degraded"
	}

	rep := model.Report{
		SchemaVersion: model.SchemaVersion,
		Tool:          model.ToolInfo{Name: model.ToolName, Version: version},
		Host: model.HostInfo{
			Hostname:      in.Hostname,
			Distro:        in.Distro,
			DistroVersion: in.DistroVersion,
			Kernel:        in.Kernel,
			Graphical:     in.Graphical,
		},
		StartedAt:  formatTime(in.Started),
		FinishedAt: formatTime(finished),
		DurationMS: duration,
		Status:     status,
		ExitCode:   exit,
		PhaseOrder: []string{"intrusion", "vulnerabilities", "update_plan"},
		Phases:     phases,
		Findings:   findings,
		Phase2:     in.Phase2,
		UpdatePlan: in.UpdatePlan,
		Warnings:   warnings,
		Coverage:   in.Coverage,
		Summary:    sum,
		Files:      in.Files,
	}
	rep.Waybar = BuildWaybar(rep)
	return rep
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

// BuildWaybar calcula el contrato estable de waybar a partir del reporte.
func BuildWaybar(rep model.Report) model.Waybar {
	highOrCrit := rep.Summary.Critical + rep.Summary.High
	medOrLow := rep.Summary.Medium + rep.Summary.Low
	text := "posture ✓"
	if highOrCrit > 0 {
		text = fmt.Sprintf("posture !%d", highOrCrit)
	} else if medOrLow > 0 {
		text = fmt.Sprintf("posture %d", medOrLow)
	}
	// La class refleja sólo lo accionable (findings); warnings/cobertura
	// incompleta/degradado van en el tooltip y en latest.md, no tiñen waybar.
	class := "ok"
	if highOrCrit > 0 || rep.Status == "error" {
		class = "critical"
	} else if medOrLow > 0 {
		class = "warn"
	}

	when := rep.FinishedAt
	if t, err := time.Parse(time.RFC3339, rep.FinishedAt); err == nil {
		when = t.Local().Format("2006-01-02 15:04")
	}
	lines := []string{fmt.Sprintf("%s · %s", rep.Host.Hostname, when)}

	// Fase 1
	phase1Count := 0
	worstSev := ""
	worstSubj := ""
	for _, f := range rep.Findings {
		if f.Phase != 1 {
			continue
		}
		phase1Count++
		if worstSev == "" || model.SeverityRank(f.Severity) > model.SeverityRank(worstSev) {
			worstSev = f.Severity
			worstSubj = f.Subject
		}
	}
	if phase1Count > 0 {
		lines = append(lines, fmt.Sprintf("F1 intrusion: %d novedad (%s)", phase1Count, worstSev))
	} else {
		lines = append(lines, "F1 intrusion: 0 novedades")
	}
	if worstSubj != "" && model.IsAlert(worstSev) {
		lines = append(lines, fmt.Sprintf("peor: %s (%s)", model.Preview(worstSubj, 60), worstSev))
	}

	// Fase 2
	kevCount := 0
	maxEPSS := 0.0
	hasEPSS := false
	if rep.Phase2 != nil {
		for _, intel := range rep.Phase2.Intel {
			if intel.KEV {
				kevCount++
			}
			if intel.EPSS != nil {
				if *intel.EPSS > maxEPSS {
					maxEPSS = *intel.EPSS
				}
				hasEPSS = true
			}
		}
	}
	epssPart := "EPSS max -"
	if hasEPSS {
		epssPart = fmt.Sprintf("EPSS max %.2f", maxEPSS)
	}
	lines = append(lines, fmt.Sprintf("F2 vulns: %d (KEV %d · %s)", rep.Summary.Phase2Findings, kevCount, epssPart))

	// Fase 3
	p3 := rep.Summary.Phase3Items
	sec := 0
	if rep.UpdatePlan != nil {
		for _, p := range rep.UpdatePlan.Packages {
			if p.Security {
				sec++
			}
		}
	}
	lines = append(lines, fmt.Sprintf("F3 updates: %d (seguridad %d)", p3, sec))

	warnCount := 0
	for _, w := range rep.Warnings {
		if warnCount >= 2 {
			break
		}
		lines = append(lines, "⚠ "+model.Preview(w, 100))
		warnCount++
	}
	if rep.Files.Markdown != "" {
		lines = append(lines, "Reporte: "+rep.Files.Markdown)
	}
	return model.Waybar{
		Text:       text,
		Tooltip:    strings.Join(lines, "\n"),
		Class:      class,
		Alt:        model.ToolName,
		Percentage: 0,
	}
}
