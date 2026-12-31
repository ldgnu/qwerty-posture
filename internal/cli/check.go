package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/baseline"
	"github.com/ldgnu/qwerty-posture/internal/env"
	"github.com/ldgnu/qwerty-posture/internal/feeds"
	"github.com/ldgnu/qwerty-posture/internal/guard"
	"github.com/ldgnu/qwerty-posture/internal/model"
	"github.com/ldgnu/qwerty-posture/internal/plan"
	"github.com/ldgnu/qwerty-posture/internal/probe"
	"github.com/ldgnu/qwerty-posture/internal/report"
	"github.com/ldgnu/qwerty-posture/internal/vuln"
)

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "imprime Report JSON por stdout")
	noNetwork := fs.Bool("no-network", false, "no realiza requests HTTP")
	noNotify := fs.Bool("no-notify", false, "no llama notify-send")
	root := fs.String("root", "/", "root alternativo")
	dataDir := fs.String("data-dir", "", "override data dir")
	cacheDir := fs.String("cache-dir", "", "override cache dir")
	phaseTimeout := fs.Duration("phase-timeout", 45*time.Second, "presupuesto por fase")
	equeryTimeout := fs.Duration("equery-timeout", 30*time.Second, "timeout equery check")
	noNice := fs.Bool("no-nice", false, "no baja prioridad")
	noBaseline := fs.Bool("no-baseline", false, "omite diff de baseline")
	quiet := fs.Bool("quiet", false, "sin salida humana por stdout")
	useVulnfox := fs.Bool("vulnfox", false, "enriquecimiento experimental VulnFox")
	if code, ok := parseFlags(fs, args, stderr); !ok {
		return code
	}
	if *phaseTimeout < 0 {
		fmt.Fprintln(stderr, "qwerty-posture: --phase-timeout no puede ser negativo")
		return 1
	}
	if *equeryTimeout <= 0 || *equeryTimeout > guard.MaxEqueryTimeout {
		fmt.Fprintf(stderr, "qwerty-posture: --equery-timeout debe estar entre 1ms y %s\n", guard.MaxEqueryTimeout)
		return 1
	}
	if !*noNice {
		_ = guard.SetNice19()
	}
	e, err := env.New(env.Options{Root: *root, DataDir: *dataDir, CacheDir: *cacheDir})
	if err != nil {
		fmt.Fprintf(stderr, "qwerty-posture: error de inicialización: %v\n", err)
		return 1
	}
	logWarn := func(w string) {
		fmt.Fprintf(stderr, "qwerty-posture: aviso: %s\n", w)
	}

	release, locked, lockErr := report.TryLock(filepath.Join(e.DataDir, "lock"))
	if lockErr != nil {
		fmt.Fprintf(stderr, "qwerty-posture: no pude tomar lock: %v\n", lockErr)
		return 1
	}
	if !locked {
		fmt.Fprintln(stderr, "qwerty-posture: otra instancia en curso; salgo sin escribir")
		return 0
	}
	defer release()

	started := e.Clock.Now()
	warnings := []string{}
	coverage := model.Coverage{Root: e.Root, Privileged: e.Privileged, Skipped: []model.Skipped{}}
	addWarn := func(ws ...string) {
		for _, w := range ws {
			if w != "" {
				warnings = append(warnings, w)
			}
		}
	}
	addSkipped := func(s model.Skipped) {
		coverage.Skipped = append(coverage.Skipped, s)
	}

	// Cargar baseline (check nunca lo modifica).
	var base *model.Baseline
	baselinePath := filepath.Join(e.DataDir, "baseline.json")
	if *noBaseline {
		addWarn("diff de baseline omitido por --no-baseline")
		addSkipped(model.Skipped{Probe: "baseline", Reason: "no_baseline", Note: "--no-baseline"})
	} else {
		b, berr := baseline.Load(baselinePath)
		switch {
		case berr == nil:
			base = b
		case errors.Is(berr, baseline.ErrNotFound):
			addWarn("sin baseline; corré `qwerty-posture baseline` para crear la foto inicial")
			addSkipped(model.Skipped{Probe: "baseline", Reason: "no_baseline", Path: baselinePath})
		case errors.Is(berr, baseline.ErrIncompatible):
			addWarn("baseline incompatible (schema_version desconocido); lo ignoro y no comparo")
			addSkipped(model.Skipped{Probe: "baseline", Reason: "schema_incompatible", Path: baselinePath})
		default:
			addWarn(fmt.Sprintf("no pude leer baseline: %v", berr))
			addSkipped(model.Skipped{Probe: "baseline", Reason: "error", Path: baselinePath, Note: berr.Error()})
		}
	}

	runner := guard.NewProcRunner()
	emergeActive, emergeReasons := guard.EmergeActive(e.FS.Join("/proc"), e.FS.Join("/var/lock/portage"))
	if emergeActive {
		addWarn("emerge en curso: chequeo de paquetes diferido (" + strings.Join(emergeReasons, ", ") + ")")
	}

	// Phase 1.
	p1Start := e.Clock.Now()
	p1Ctx := context.Background()
	var p1Cancel context.CancelFunc = func() {}
	if *phaseTimeout > 0 {
		p1Ctx, p1Cancel = context.WithTimeout(context.Background(), *phaseTimeout)
	}
	pctx := probe.NewCtx(e, runner, emergeActive, *equeryTimeout)
	pctx.Context = p1Ctx
	results := probe.RunAll(p1Ctx, pctx)
	p1TimedOut := p1Ctx.Err() == context.DeadlineExceeded
	p1Cancel()

	p1Warnings := []string{}
	checks1 := make([]model.CheckInfo, 0, len(results))
	phase1Degraded := false
	for _, r := range results {
		checks1 = append(checks1, model.CheckInfo{ID: r.Check, Status: r.Status, Items: len(r.Items), Note: r.Note})
		for _, w := range r.Warnings {
			p1Warnings = append(p1Warnings, w)
		}
		for _, s := range r.Skipped {
			addSkipped(s)
		}
		if r.Status != probe.StatusOK {
			phase1Degraded = true
		}
	}
	if p1TimedOut {
		p1Warnings = append(p1Warnings, "fase 1: presupuesto agotado; continúo con fase 2")
	}
	addWarn(p1Warnings...)
	p1Findings, diffWarns := baseline.Diff(base, results, e.Clock.Now())
	addWarn(diffWarns...)
	p1Duration := e.Clock.Now().Sub(p1Start)
	p1Status := "ok"
	if p1TimedOut {
		p1Status = "timeout"
	} else if phase1Degraded || len(p1Warnings) > 0 {
		p1Status = "degraded"
	}
	phase1 := model.Phase{
		ID:            1,
		Name:          "intrusion",
		Status:        p1Status,
		DurationMS:    p1Duration.Milliseconds(),
		FindingsCount: len(p1Findings),
		Checks:        checks1,
		Warnings:      p1Warnings,
	}

	// Phase 2.
	p2Start := e.Clock.Now()
	p2Ctx := context.Background()
	var p2Cancel context.CancelFunc = func() {}
	if *phaseTimeout > 0 {
		p2Ctx, p2Cancel = context.WithTimeout(context.Background(), *phaseTimeout)
	}
	mgr := feeds.NewManager(e.CacheDir, func() time.Time { return e.Clock.Now() }, *noNetwork, Version)
	vres := vuln.Run(p2Ctx, vuln.Options{
		OS:            e.Distro,
		Distro:        e.Distro.Distro(),
		KernelRelease: e.Kernel,
		Runner:        runner,
		CacheDir:      e.CacheDir,
		NoNetwork:     *noNetwork,
		Feeds:         mgr,
		Now:           func() time.Time { return e.Clock.Now() },
		UseVulnFox:    *useVulnfox,
	})
	p2TimedOut := p2Ctx.Err() == context.DeadlineExceeded
	p2Cancel()
	p2Warnings := append([]string{}, vres.Warnings...)
	if p2TimedOut {
		p2Warnings = append(p2Warnings, "fase 2: presupuesto agotado; uso lo colectado")
	}
	for _, s := range vres.Skipped {
		addSkipped(s)
	}
	addWarn(p2Warnings...)
	p2Duration := e.Clock.Now().Sub(p2Start)
	p2Status := "ok"
	if p2TimedOut {
		p2Status = "timeout"
	} else if len(p2Warnings) > 0 || vres.Phase2.GLSA.Status == "degraded" || vres.Phase2.GLSA.Status == "error" || vres.Phase2.Debsecan.Status == "error" {
		p2Status = "degraded"
	}
	phase2 := model.Phase{
		ID:            2,
		Name:          "vulnerabilities",
		Status:        p2Status,
		DurationMS:    p2Duration.Milliseconds(),
		FindingsCount: len(vres.Findings),
		Checks:        []model.CheckInfo{},
		Warnings:      p2Warnings,
	}

	// Phase 3 (sólo estructura, nunca ejecuta).
	p3Start := e.Clock.Now()
	updatePlan := plan.Build(e.Distro.Distro(), vres.GLSAs, vres.AptPackages)
	p3Duration := e.Clock.Now().Sub(p3Start)
	phase3 := model.Phase{
		ID:            3,
		Name:          "update_plan",
		Status:        "ok",
		DurationMS:    p3Duration.Milliseconds(),
		FindingsCount: 0,
		Checks:        []model.CheckInfo{},
		Warnings:      []string{},
	}

	allFindings := make([]model.Finding, 0, len(p1Findings)+len(vres.Findings))
	allFindings = append(allFindings, p1Findings...)
	allFindings = append(allFindings, vres.Findings...)

	finished := e.Clock.Now()
	initialFiles := report.Paths(e.DataDir, e.Hostname)
	rep := report.Build(report.Input{
		Version:       Version,
		Hostname:      e.Hostname,
		Distro:        e.DistroID(),
		DistroVersion: e.Distro.VersionID,
		Kernel:        e.Kernel,
		Graphical:     e.Graphical,
		Started:       started,
		Finished:      finished,
		Phases:        []model.Phase{phase1, phase2, phase3},
		Findings:      allFindings,
		Phase2:        &vres.Phase2,
		UpdatePlan:    &updatePlan,
		Warnings:      warnings,
		Coverage:      coverage,
		Files:         initialFiles,
	})
	files, werr := report.Write(&rep, e.DataDir, e.Hostname, e.Clock.Now())
	if werr != nil {
		fmt.Fprintf(stderr, "qwerty-posture: error fatal escribiendo reporte: %v\n", werr)
		return 1
	}
	rep.Files = files

	// Notificación (opcional, con dedupe).
	ctxNotify := context.Background()
	notifier := &report.RunnerNotifier{Runner: runner}
	_ = report.NotifyIfNeeded(ctxNotify, notifier, runner, e.CacheDir, e.Hostname, allFindings, e.Graphical, *noNotify, e.Clock.Now())

	for _, w := range warnings {
		logWarn(w)
	}

	if *jsonOut {
		data, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "qwerty-posture: error serializando JSON: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, string(data))
	} else if !*quiet {
		printHuman(stdout, rep)
	}
	return rep.ExitCode
}

func printHuman(w io.Writer, rep model.Report) {
	fmt.Fprintf(w, "qwerty-posture %s — %s (%s %s)\n", rep.Tool.Version, rep.Host.Hostname, rep.Host.Distro, rep.Host.DistroVersion)
	fmt.Fprintf(w, "Estado: %s · exit %d · duración %d ms\n", rep.Status, rep.ExitCode, rep.DurationMS)
	fmt.Fprintln(w, "Fases:")
	for _, p := range rep.Phases {
		fmt.Fprintf(w, "  %d) %s: %s (%d findings, %d ms)\n", p.ID, p.Name, p.Status, p.FindingsCount, p.DurationMS)
	}
	if len(rep.Findings) == 0 {
		fmt.Fprintln(w, "Sin hallazgos.")
	} else {
		fmt.Fprintf(w, "Hallazgos (%d):\n", len(rep.Findings))
		for _, f := range rep.Findings {
			fmt.Fprintf(w, "  - [%s] F%d %s — %s\n", f.Severity, f.Phase, f.Subject, f.Title)
		}
	}
	if rep.UpdatePlan != nil {
		fmt.Fprintf(w, "Plan de actualización (manual, %s):\n", rep.UpdatePlan.Manager)
		for _, c := range rep.UpdatePlan.SuggestedCommands {
			fmt.Fprintf(w, "  - %s\n", c)
		}
		for _, c := range rep.UpdatePlan.GLSACommands {
			fmt.Fprintf(w, "  - %s\n", c)
		}
		if len(rep.UpdatePlan.Packages) > 0 {
			fmt.Fprintf(w, "  - %d paquete(s) pendiente(s)\n", len(rep.UpdatePlan.Packages))
		}
	}
	if len(rep.Warnings) > 0 {
		fmt.Fprintf(w, "Avisos (%d): ver stderr o latest.md\n", len(rep.Warnings))
	}
	fmt.Fprintf(w, "Reporte: %s\n", rep.Files.Markdown)
}
