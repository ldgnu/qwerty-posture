package report

import (
	"fmt"
	"strings"

	"github.com/ldgnu/qwerty-posture/internal/model"
)

// RenderMarkdown arma el resumen humano con las fases en orden 1→2→3.
func RenderMarkdown(rep model.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# qwerty-posture — %s\n\n", rep.Host.Hostname)
	fmt.Fprintf(&b, "- Fecha: %s\n", rep.FinishedAt)
	fmt.Fprintf(&b, "- Host: %s · %s %s · kernel %s\n", rep.Host.Hostname, rep.Host.Distro, rep.Host.DistroVersion, rep.Host.Kernel)
	fmt.Fprintf(&b, "- Estado: **%s** · exit `%d` · duración %d ms\n", rep.Status, rep.ExitCode, rep.DurationMS)
	fmt.Fprintf(&b, "- Resumen: critical=%d high=%d medium=%d low=%d info=%d · warnings=%d · degradado=%v\n\n",
		rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium, rep.Summary.Low, rep.Summary.Info, rep.Summary.Warnings, rep.Summary.Degraded)

	b.WriteString("## Fase 1 — ¿Me metieron?\n\n")
	p1 := findingsByPhase(rep.Findings, 1)
	if len(p1) == 0 {
		b.WriteString("Sin evidencia de compromiso: no hay novedades de fase 1 respecto del baseline.\n\n")
	} else {
		renderFindings(&b, p1)
	}
	var phase1 *model.Phase
	for i := range rep.Phases {
		if rep.Phases[i].ID == 1 {
			phase1 = &rep.Phases[i]
		}
	}
	if phase1 != nil {
		fmt.Fprintf(&b, "Chequeos de fase 1 (%s, %d ms):\n\n", phase1.Status, phase1.DurationMS)
		for _, ch := range phase1.Checks {
			line := fmt.Sprintf("- `%s`: %s (%d items)", ch.ID, ch.Status, ch.Items)
			if ch.Note != "" {
				line += " — " + ch.Note
			}
			b.WriteString(line + "\n")
		}
		b.WriteString("\n")
	}

	b.WriteString("## Fase 2 — Vulnerabilidades según lo instalado\n\n")
	if rep.Phase2 != nil {
		fmt.Fprintf(&b, "- GLSA: %s", rep.Phase2.GLSA.Status)
		if len(rep.Phase2.GLSA.Affected) > 0 {
			fmt.Fprintf(&b, " (%s)", strings.Join(rep.Phase2.GLSA.Affected, ", "))
		}
		if rep.Phase2.GLSA.Reason != "" {
			fmt.Fprintf(&b, " — %s", rep.Phase2.GLSA.Reason)
		}
		b.WriteString("\n")
		fmt.Fprintf(&b, "- Debsecan/apt: %s", rep.Phase2.Debsecan.Status)
		if rep.Phase2.Debsecan.Suite != "" {
			fmt.Fprintf(&b, " suite=%s", rep.Phase2.Debsecan.Suite)
		}
		if rep.Phase2.Debsecan.Source != "" {
			fmt.Fprintf(&b, " source=%s", rep.Phase2.Debsecan.Source)
		}
		if rep.Phase2.Debsecan.Count > 0 {
			fmt.Fprintf(&b, " count=%d", rep.Phase2.Debsecan.Count)
		}
		if rep.Phase2.Debsecan.Reason != "" {
			fmt.Fprintf(&b, " — %s", rep.Phase2.Debsecan.Reason)
		}
		b.WriteString("\n")
		fmt.Fprintf(&b, "- Kernel: %s (fuente local: %s; CVEs: %d; KEV kernel: %d)\n",
			rep.Phase2.Kernel.Release, rep.Phase2.Kernel.LocalSource, len(rep.Phase2.Kernel.CVEs), rep.Phase2.Kernel.KEVKernelEntries)
		fmt.Fprintf(&b, "- Feeds: KEV=%s (age %.1fh, stale=%v) · EPSS=%s (age %.1fh, stale=%v)\n\n",
			rep.Phase2.Feeds.KEV.Source, rep.Phase2.Feeds.KEV.AgeHours, rep.Phase2.Feeds.KEV.Stale,
			rep.Phase2.Feeds.EPSS.Source, rep.Phase2.Feeds.EPSS.AgeHours, rep.Phase2.Feeds.EPSS.Stale)
	}
	p2 := findingsByPhase(rep.Findings, 2)
	if len(p2) == 0 {
		b.WriteString("Sin vulnerabilidades locales reportadas.\n\n")
	} else {
		renderFindings(&b, p2)
	}

	b.WriteString("## Fase 3 — Para actualizar (manual)\n\n")
	if rep.UpdatePlan != nil {
		fmt.Fprintf(&b, "- Manager: `%s`\n", rep.UpdatePlan.Manager)
		if len(rep.UpdatePlan.SuggestedCommands) > 0 {
			b.WriteString("- Comandos sugeridos:\n")
			for _, c := range rep.UpdatePlan.SuggestedCommands {
				fmt.Fprintf(&b, "  - `%s`\n", c)
			}
		}
		if len(rep.UpdatePlan.GLSACommands) > 0 {
			b.WriteString("- GLSAs:\n")
			for _, c := range rep.UpdatePlan.GLSACommands {
				fmt.Fprintf(&b, "  - `%s`\n", c)
			}
		}
		if len(rep.UpdatePlan.Packages) > 0 {
			fmt.Fprintf(&b, "- Paquetes pendientes: %d\n", len(rep.UpdatePlan.Packages))
			for _, p := range rep.UpdatePlan.Packages {
				sec := ""
				if p.Security {
					sec = " [seguridad]"
				}
				fmt.Fprintf(&b, "  - `%s` %s → %s%s\n", p.Name, p.Current, p.Available, sec)
			}
		}
		if rep.UpdatePlan.RebootRequired {
			b.WriteString("- **Reinicio requerido**: hay kernel nuevo.\n")
		}
		if rep.UpdatePlan.Note != "" {
			fmt.Fprintf(&b, "- %s\n", rep.UpdatePlan.Note)
		}
	}
	b.WriteString("\n")

	if len(rep.Warnings) > 0 {
		b.WriteString("## Avisos\n\n")
		for _, w := range rep.Warnings {
			fmt.Fprintf(&b, "- %s\n", w)
		}
		b.WriteString("\n")
	}
	if len(rep.Coverage.Skipped) > 0 {
		b.WriteString("## Cobertura incompleta\n\n")
		fmt.Fprintf(&b, "- Root: `%s` · privilegiado: %v\n", rep.Coverage.Root, rep.Coverage.Privileged)
		for _, s := range rep.Coverage.Skipped {
			line := fmt.Sprintf("- `%s`: %s", s.Probe, s.Reason)
			if s.Path != "" {
				line += " (" + s.Path + ")"
			}
			if s.Note != "" {
				line += " — " + s.Note
			}
			b.WriteString(line + "\n")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func findingsByPhase(fs []model.Finding, phase int) []model.Finding {
	var out []model.Finding
	for _, f := range fs {
		if f.Phase == phase {
			out = append(out, f)
		}
	}
	return out
}

func renderFindings(b *strings.Builder, fs []model.Finding) {
	fmt.Fprintf(b, "### Hallazgos (%d)\n\n", len(fs))
	for _, f := range fs {
		fmt.Fprintf(b, "- [**%s**] `%s` — %s\n", f.Severity, f.Subject, f.Title)
		fmt.Fprintf(b, "  - %s\n", f.Detail)
		if f.Recommendation != "" {
			fmt.Fprintf(b, "  - Recomendación: %s\n", f.Recommendation)
		}
	}
	b.WriteString("\n")
}
