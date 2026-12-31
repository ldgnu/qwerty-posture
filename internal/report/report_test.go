package report_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/guard"
	"github.com/ldgnu/qwerty-posture/internal/model"
	"github.com/ldgnu/qwerty-posture/internal/report"
	"github.com/ldgnu/qwerty-posture/internal/testutil"
)

func baseInput(now time.Time) report.Input {
	return report.Input{
		Version: "0.1.0", Hostname: "host", Distro: "gentoo", DistroVersion: "2.17", Kernel: "6.12.7",
		Started: now, Finished: now.Add(2 * time.Second),
		Phases: []model.Phase{
			{ID: 1, Name: "intrusion", Status: "ok", Checks: []model.CheckInfo{}, Warnings: []string{}},
			{ID: 2, Name: "vulnerabilities", Status: "ok", Checks: []model.CheckInfo{}, Warnings: []string{}},
			{ID: 3, Name: "update_plan", Status: "ok", Checks: []model.CheckInfo{}, Warnings: []string{}},
		},
		Phase2:     &model.Phase2{Intel: map[string]model.IntelInfo{}},
		UpdatePlan: &model.UpdatePlan{Manager: "emerge", Packages: []model.UpdatePackage{}, SuggestedCommands: []string{}, GLSACommands: []string{}},
		Coverage:   model.Coverage{Root: "/", Skipped: []model.Skipped{}},
		Files:      model.ReportFiles{Markdown: "/data/latest.md"},
	}
}

func compareWaybarGolden(t *testing.T, goldenRel string, w model.Waybar) {
	t.Helper()
	data := testutil.LoadGolden(t, goldenRel)
	var want model.Waybar
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	if w.Text != want.Text || w.Class != want.Class || w.Alt != want.Alt || w.Percentage != want.Percentage {
		t.Fatalf("waybar %s: got %+v want %+v", goldenRel, w, want)
	}
	if w.Tooltip == "" {
		t.Fatal("tooltip vacío")
	}
}

func TestBuildSummaryStatusAndWaybar(t *testing.T) {
	now := time.Date(2026, 12, 31, 9, 2, 0, 0, time.Local)
	rep := report.Build(baseInput(now))
	if rep.Status != "ok" || rep.ExitCode != 0 || rep.Summary.Degraded {
		t.Fatalf("report ok inesperado: status=%s exit=%d summary=%+v", rep.Status, rep.ExitCode, rep.Summary)
	}
	if rep.PhaseOrder[0] != "intrusion" || rep.PhaseOrder[1] != "vulnerabilities" || rep.PhaseOrder[2] != "update_plan" {
		t.Fatalf("phase_order=%v", rep.PhaseOrder)
	}
	if rep.Phases[0].ID != 1 || rep.Phases[1].ID != 2 || rep.Phases[2].ID != 3 {
		t.Fatalf("fases fuera de orden: %+v", rep.Phases)
	}
	compareWaybarGolden(t, "waybar-ok.json", rep.Waybar)

	// degraded con warnings/cobertura y sin findings => ok + ✓, warnings en tooltip
	inWarn := baseInput(now)
	inWarn.Warnings = []string{"algo degradado"}
	inWarn.Coverage.Skipped = []model.Skipped{{Probe: "files.sudoers", Reason: "permission_denied", Path: "/etc/sudoers"}}
	inWarn.Phases[0].Status = "degraded"
	repWarn := report.Build(inWarn)
	if repWarn.Status != "degraded" || repWarn.ExitCode != 0 || repWarn.Waybar.Class != "ok" || repWarn.Waybar.Text != "posture ✓" {
		t.Fatalf("report degradado sin findings debía ser ok/✓: status=%s exit=%d waybar=%+v", repWarn.Status, repWarn.ExitCode, repWarn.Waybar)
	}
	if !strings.Contains(repWarn.Waybar.Tooltip, "algo degradado") {
		t.Fatalf("tooltip sin warning: %q", repWarn.Waybar.Tooltip)
	}
	compareWaybarGolden(t, "waybar-ok.json", repWarn.Waybar)

	// finding medio => warn, texto posture 1
	inMed := baseInput(now)
	inMed.Findings = []model.Finding{{ID: "p1.x.modified:/x", Phase: 1, Category: "intrusion", Severity: "medium", Subject: "/x", Title: "Cambio", Fingerprint: "sha256:med"}}
	repMed := report.Build(inMed)
	if repMed.Status != "findings" || repMed.ExitCode != 1 || repMed.Waybar.Class != "warn" || repMed.Waybar.Text != "posture 1" {
		t.Fatalf("report medium: %+v", repMed)
	}

	// finding high/critical => critical, text !N
	inCrit := baseInput(now)
	inCrit.Findings = []model.Finding{
		{ID: "p1.x.modified:/x", Phase: 1, Category: "intrusion", Severity: "high", Subject: "/x", Title: "Cambio", Fingerprint: "sha256:high"},
		{ID: "p2.cve:y", Phase: 2, Category: "vulnerability", Severity: "critical", Subject: "CVE-2024-0001", Title: "CVE", Fingerprint: "sha256:crit"},
	}
	repCrit := report.Build(inCrit)
	if repCrit.Status != "findings" || repCrit.ExitCode != 1 || repCrit.Waybar.Class != "critical" || repCrit.Waybar.Text != "posture !2" {
		t.Fatalf("report critical: %+v", repCrit)
	}
	if repCrit.Summary.Critical != 1 || repCrit.Summary.High != 1 || repCrit.Summary.Phase1Findings != 1 || repCrit.Summary.Phase2Findings != 1 {
		t.Fatalf("summary critical=%+v", repCrit.Summary)
	}
	compareWaybarGolden(t, "waybar-critical.json", repCrit.Waybar)
	// info no cuenta exit
	inInfo := baseInput(now)
	inInfo.Findings = []model.Finding{{Phase: 1, Severity: "info", Subject: "mod:x", Title: "info", Fingerprint: "fp"}}
	repInfo := report.Build(inInfo)
	if repInfo.ExitCode != 0 || repInfo.Waybar.Text != "posture ✓" {
		t.Fatalf("finding info no debe alertar: exit=%d waybar=%+v", repInfo.ExitCode, repInfo.Waybar)
	}
}

func TestRenderMarkdownOrderAndSections(t *testing.T) {
	now := time.Date(2026, 12, 31, 9, 2, 0, 0, time.UTC)
	in := baseInput(now)
	in.Findings = []model.Finding{
		{ID: "p1.a", Phase: 1, Severity: "high", Subject: "/etc/sudoers", Title: "sudoers modificado", Detail: "detalle", Recommendation: "revisar"},
		{ID: "p2.b", Phase: 2, Severity: "critical", Subject: "GLSA-202401-01", Title: "GLSA afecta", Detail: "detalle2"},
	}
	in.Warnings = []string{"aviso de prueba"}
	in.Coverage.Skipped = []model.Skipped{{Probe: "files.sudoers", Reason: "permission_denied", Path: "/etc/sudoers"}}
	in.UpdatePlan = &model.UpdatePlan{
		Manager: "emerge", SuggestedCommands: []string{"sudo emerge --sync"},
		GLSACommands: []string{"sudo glsa-check --fix GLSA-202401-01"}, Packages: []model.UpdatePackage{{Name: "x", Current: "1", Available: "2"}},
		Note: "manual",
	}
	in.Phase2 = &model.Phase2{
		GLSA: model.GLSAInfo{Status: "ok", Affected: []string{"GLSA-202401-01"}},
		Debsecan: model.DebsecanInfo{Status: "skipped", Reason: "not_debian"},
		Kernel: model.KernelInfo{Release: "6.12.7", LocalSource: "glsa", CVEs: []string{"CVE-2024-0001"}},
		Feeds: model.FeedsStatus{KEV: model.FeedStatus{Source: "cache"}, EPSS: model.FeedStatus{Source: "cache"}},
		Intel: map[string]model.IntelInfo{},
	}
	rep := report.Build(in)
	md := report.RenderMarkdown(rep)
	i1 := strings.Index(md, "## Fase 1")
	i2 := strings.Index(md, "## Fase 2")
	i3 := strings.Index(md, "## Fase 3")
	if i1 < 0 || i2 < 0 || i3 < 0 || !(i1 < i2 && i2 < i3) {
		t.Fatalf("orden de secciones incorrecto:\n%s", md)
	}
	for _, want := range []string{"/etc/sudoers", "sudoers modificado", "GLSA-202401-01", "sudo glsa-check --fix", "Para actualizar (manual)", "aviso de prueba", "permission_denied"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown no contiene %q:\n%s", want, md)
		}
	}
}

func TestWritePermissionsPruneAndLock(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 31, 9, 2, 0, 0, time.UTC)
	rep := report.Build(baseInput(now))
	// crear 35 reportes viejos para poda
	reportsDir := filepath.Join(dir, "reports", "host")
	if err := os.MkdirAll(reportsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 35; i++ {
		name := filepath.Join(reportsDir, time.Date(2026, 1, 1+i, 0, 0, 0, 0, time.UTC).Format("20060102-150405")+".json")
		_ = os.WriteFile(name, []byte("{}"), 0o600)
	}
	files, err := report.Write(&rep, dir, "host", now)
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{
		files.JSON: 0o600, files.Markdown: 0o600, files.Waybar: 0o644,
	} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != want {
			t.Fatalf("%s perm=%o want %o", p, st.Mode().Perm(), want)
		}
	}
	wb, _ := os.ReadFile(files.Waybar)
	if strings.Count(strings.TrimSpace(string(wb)), "\n") != 0 {
		t.Fatalf("waybar.json debe ser una línea: %q", wb)
	}
	entries, _ := os.ReadDir(reportsDir)
	if len(entries) > 30 {
		t.Fatalf("poda no aplicada: %d reportes", len(entries))
	}
	// json válido y files seteados
	var parsed model.Report
	data, _ := os.ReadFile(files.JSON)
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Files.Waybar != files.Waybar || parsed.Waybar.Text == "" {
		t.Fatalf("json no tiene files/waybar: %+v", parsed.Files)
	}
	// lock
	lockPath := filepath.Join(dir, "lock")
	rel, ok, err := report.TryLock(lockPath)
	if err != nil || !ok {
		t.Fatalf("primer lock: ok=%v err=%v", ok, err)
	}
	if _, ok2, _ := report.TryLock(lockPath); ok2 {
		t.Fatal("segundo lock debía fallar")
	}
	rel()
	rel2, ok3, err := report.TryLock(lockPath)
	if err != nil || !ok3 {
		t.Fatalf("lock tras release: ok=%v err=%v", ok3, err)
	}
	rel2()
}

func TestNotifyDedupeSessionAndNoNotify(t *testing.T) {
	cache := t.TempDir()
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	findings := []model.Finding{{Severity: "high", Subject: "/etc/sudoers", Title: "sudoers modificado", Fingerprint: "sha256:fp1"}}
	runner := &testutil.FakeRunner{Handler: func(ctx context.Context, name string, args []string) (guard.Result, error) {
		if name != "notify-send" {
			t.Errorf("binario inesperado: %s", name)
		}
		return guard.Result{ExitCode: 0}, nil
	}}
	notifier := &report.RunnerNotifier{Runner: runner, Timeout: time.Second}
	// sin sesión gráfica no llama
	if report.NotifyIfNeeded(context.Background(), notifier, runner, cache, "host", findings, false, false, now) {
		t.Fatal("sin sesión gráfica no debía notificar")
	}
	if len(runner.Calls) != 0 {
		t.Fatal("no debía ejecutar notify-send")
	}
	// --no-notify
	if report.NotifyIfNeeded(context.Background(), notifier, runner, cache, "host", findings, true, true, now) {
		t.Fatal("--no-notify no debía notificar")
	}
	// primera vez sí
	if !report.NotifyIfNeeded(context.Background(), notifier, runner, cache, "host", findings, true, false, now) {
		t.Fatal("primera corrida debía notificar")
	}
	if len(runner.Calls) != 1 {
		t.Fatalf("calls=%d want 1", len(runner.Calls))
	}
	args := strings.Join(runner.Calls[0].Args, " ")
	if !strings.Contains(args, "-u critical") || !strings.Contains(args, "-a qwerty-posture") {
		t.Fatalf("args notify-send inesperados: %q", args)
	}
	// segunda corrida con mismo fingerprint: dedupe
	if report.NotifyIfNeeded(context.Background(), notifier, runner, cache, "host", findings, true, false, now) {
		t.Fatal("segunda corrida no debía notificar por dedupe")
	}
	if len(runner.Calls) != 1 {
		t.Fatalf("calls tras dedupe=%d", len(runner.Calls))
	}
	// nuevo fingerprint sí notifica
	findings2 := append(findings, model.Finding{Severity: "medium", Subject: "x", Title: "y", Fingerprint: "sha256:fp2"})
	if !report.NotifyIfNeeded(context.Background(), notifier, runner, cache, "host", findings2, true, false, now) {
		t.Fatal("fingerprint nuevo debía notificar")
	}
	if len(runner.Calls) != 2 {
		t.Fatalf("calls=%d want 2", len(runner.Calls))
	}
	if _, err := os.Stat(report.NotifyStatePath(cache)); err != nil {
		t.Fatal("no se guardó notify-state.json")
	}
	// sin notify-send en PATH no llama
	runnerMissing := &testutil.FakeRunner{Missing: map[string]bool{"notify-send": true}}
	cache2 := t.TempDir()
	if report.NotifyIfNeeded(context.Background(), &report.RunnerNotifier{Runner: runnerMissing}, runnerMissing, cache2, "host", findings, true, false, now) {
		t.Fatal("sin notify-send no debía notificar")
	}
	if len(runnerMissing.Calls) != 0 {
		t.Fatal("no debía ejecutar notify-send ausente")
	}
}

func TestNotifyStatePurge(t *testing.T) {
	st := &report.NotifyState{SchemaVersion: 1, Fingerprints: []string{"old"}, UpdatedAt: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)}
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	st2 := report.UpdateNotifyState(st, "host", []string{"new"}, now)
	if len(st2.Fingerprints) != 1 || st2.Fingerprints[0] != "new" {
		t.Fatalf("purge por vejez falló: %+v", st2)
	}
	var many []string
	for i := 0; i < 600; i++ {
		many = append(many, fmt.Sprintf("fp-%03d", i))
	}
	st3 := report.UpdateNotifyState(&report.NotifyState{}, "host", many, now)
	if len(st3.Fingerprints) != 500 {
		t.Fatalf("debería recortar a 500, tiene %d", len(st3.Fingerprints))
	}
}
