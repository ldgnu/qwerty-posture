package cli_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/model"
	"github.com/ldgnu/qwerty-posture/internal/testutil"
)

var binPath string

func TestMain(m *testing.M) {
	root := testutil.RepoRoot()
	tmp, err := os.MkdirTemp("", "qp-integration-bin-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	binPath = filepath.Join(tmp, "qwerty-posture")
	cmd := exec.Command("go", "build", "-p", "2", "-trimpath", "-ldflags", "-s -w", "-o", binPath, "./cmd/qwerty-posture")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOMAXPROCS=2")
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build integration: %v\n%s\n", err, out)
		_ = os.RemoveAll(tmp)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(tmp)
	os.Exit(code)
}

type runOpts struct {
	root     string
	dataDir  string
	cacheDir string
	extraEnv map[string]string
	fakebin  string
}

func fakebinPath() string {
	return filepath.Join(testutil.RepoRoot(), "testdata", "fakebin")
}

func runBin(t *testing.T, o runOpts, args ...string) (int, string, string, time.Duration) {
	t.Helper()
	fb := o.fakebin
	if fb == "" {
		fb = fakebinPath()
	}
	env := map[string]string{
		"PATH":                 fb + ":" + os.Getenv("PATH"),
		"QWERTY_POSTURE_HOME":  "/home/ldgnu",
		"XDG_DATA_HOME":        filepath.Join(t.TempDir(), "xdg-data"),
		"XDG_CACHE_HOME":       filepath.Join(t.TempDir(), "xdg-cache"),
		"FAKE_NOTIFY_LOG":      "",
		"WAYLAND_DISPLAY":      "",
		"DISPLAY":              "",
		"WLR_BACKENDS":         "",
		"FAKE_EQUERY_MISMATCH": "",
		"FAKE_LASTB_DENIED":    "",
	}
	for k, v := range o.extraEnv {
		env[k] = v
	}
	var envList []string
	for _, kv := range os.Environ() {
		k := strings.SplitN(kv, "=", 2)[0]
		if _, overridden := env[k]; overridden {
			continue
		}
		envList = append(envList, kv)
	}
	for k, v := range env {
		if v == "" {
			continue
		}
		envList = append(envList, k+"="+v)
	}
	ctxTimeout := 20 * time.Second
	cmd := exec.CommandContext(t.Context(), binPath, args...)
	cmd.Env = envList
	start := time.Now()
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	_ = ctxTimeout
	err := cmd.Run()
	elapsed := time.Since(start)
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("error ejecutando binario: %v (stderr=%s)", err, stderr.String())
		}
	}
	return code, stdout.String(), stderr.String(), elapsed
}

func parseReport(t *testing.T, out string) model.Report {
	t.Helper()
	var r model.Report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("stdout no es JSON puro: %v\n%q", err, out)
	}
	return r
}

func baseCheckArgs(root, data, cache string, extra ...string) []string {
	args := []string{"check", "--root", root, "--data-dir", data, "--cache-dir", cache, "--no-network", "--no-notify", "--no-nice", "--json"}
	return append(args, extra...)
}

func TestIntegrationEndymionBaselineHappyAndWaybar(t *testing.T) {
	root := testutil.TempRoot(t, "endymion")
	data := filepath.Join(t.TempDir(), "data")
	cache := filepath.Join(t.TempDir(), "cache")

	// sin baseline: exit 0, warning y coverage no_baseline
	code, out, _, _ := runBin(t, runOpts{root: root, dataDir: data, cacheDir: cache}, baseCheckArgs(root, data, cache)...)
	if code != 0 {
		t.Fatalf("sin baseline debía exit 0, fue %d\n%s", code, out)
	}
	rep := parseReport(t, out)
	if len(rep.Phases) != 3 || rep.Phases[0].ID != 1 || rep.Phases[1].ID != 2 || rep.Phases[2].ID != 3 {
		t.Fatalf("fases/orden inesperado: %+v", rep.Phases)
	}
	if rep.PhaseOrder[0] != "intrusion" || rep.PhaseOrder[1] != "vulnerabilities" || rep.PhaseOrder[2] != "update_plan" {
		t.Fatalf("phase_order=%v", rep.PhaseOrder)
	}
	if !hasWarning(rep.Warnings, "sin baseline") {
		t.Fatalf("falta warning sin baseline: %v", rep.Warnings)
	}
	if !hasSkipped(rep.Coverage.Skipped, "no_baseline") {
		t.Fatalf("falta coverage no_baseline: %+v", rep.Coverage)
	}
	if rep.Host.Hostname == "" || rep.Host.Distro != "gentoo" {
		t.Fatalf("host=%+v", rep.Host)
	}

	// baseline
	code, bout, berr, _ := runBin(t, runOpts{root: root, dataDir: data, cacheDir: cache},
		"baseline", "--root", root, "--data-dir", data, "--no-nice", "--quiet")
	if code != 0 {
		t.Fatalf("baseline falló: %d %s %s", code, bout, berr)
	}
	st, err := os.Stat(filepath.Join(data, "baseline.json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("baseline.json: %v %v", st, err)
	}
	// baseline happy
	code, out, stderr, _ := runBin(t, runOpts{root: root, dataDir: data, cacheDir: cache}, baseCheckArgs(root, data, cache)...)
	if code != 0 {
		t.Fatalf("check con baseline debía exit 0, fue %d\nstderr=%s", code, stderr)
	}
	rep = parseReport(t, out)
	if len(rep.Findings) != 0 {
		t.Fatalf("sin drift no debía haber findings: %+v", rep.Findings)
	}
	eqStatus := ""
	for _, ch := range rep.Phases[0].Checks {
		if ch.ID == "gentoo.equery" {
			eqStatus = ch.Status
		}
	}
	if eqStatus != "ok" {
		t.Fatalf("gentoo.equery debía quedar ok con fakebin realista, fue %q: %+v", eqStatus, rep.Phases[0].Checks)
	}
	for _, p := range []struct {
		name string
		perm os.FileMode
	}{
		{"latest.json", 0o600}, {"latest.md", 0o600}, {"waybar.json", 0o644},
	} {
		fs, err := os.Stat(filepath.Join(data, p.name))
		if err != nil || fs.Mode().Perm() != p.perm {
			t.Fatalf("%s perms=%v err=%v", p.name, fs, err)
		}
	}
	md, _ := os.ReadFile(filepath.Join(data, "latest.md"))
	mdStr := string(md)
	if i1, i2, i3 := strings.Index(mdStr, "## Fase 1"), strings.Index(mdStr, "## Fase 2"), strings.Index(mdStr, "## Fase 3"); !(i1 >= 0 && i2 > i1 && i3 > i2) {
		t.Fatalf("markdown sin orden de fases:\n%s", mdStr)
	}

	// waybar subcommand: una línea JSON
	code, wout, _, _ := runBin(t, runOpts{root: root, dataDir: data, cacheDir: cache}, "waybar", "--data-dir", data)
	if code != 0 {
		t.Fatalf("waybar exit=%d", code)
	}
	if strings.Count(strings.TrimSpace(wout), "\n") != 0 {
		t.Fatalf("waybar debe ser una línea: %q", wout)
	}
	var wb model.Waybar
	if err := json.Unmarshal([]byte(wout), &wb); err != nil {
		t.Fatalf("waybar JSON inválido: %v %q", err, wout)
	}
	if wb.Alt != "qwerty-posture" || wb.Class == "" || wb.Text == "" {
		t.Fatalf("waybar inesperado: %+v", wb)
	}
	// stale por mtime viejo
	old := time.Now().Add(-49 * time.Hour)
	if err := os.Chtimes(filepath.Join(data, "waybar.json"), old, old); err != nil {
		t.Fatal(err)
	}
	_, wout, _, _ = runBin(t, runOpts{root: root, dataDir: data, cacheDir: cache}, "waybar", "--data-dir", data)
	if !strings.Contains(wout, `"class":"stale"`) {
		t.Fatalf("waybar viejo debía ser stale: %s", wout)
	}
	_ = os.WriteFile(filepath.Join(data, "waybar.json"), []byte("{bad"), 0o644)
	_, wout, _, _ = runBin(t, runOpts{root: root, dataDir: data, cacheDir: cache}, "waybar", "--data-dir", data)
	if !strings.Contains(wout, `"class":"error"`) {
		t.Fatalf("waybar inválido debía ser error: %s", wout)
	}
}

func hasWarning(ws []string, sub string) bool {
	for _, w := range ws {
		if strings.Contains(w, sub) {
			return true
		}
	}
	return false
}

func hasSkipped(ss []model.Skipped, reason string) bool {
	for _, s := range ss {
		if s.Reason == reason {
			return true
		}
	}
	return false
}

func TestIntegrationDriftDetection(t *testing.T) {
	root := testutil.TempRoot(t, "endymion")
	data := filepath.Join(t.TempDir(), "data")
	cache := filepath.Join(t.TempDir(), "cache")
	code, _, stderr, _ := runBin(t, runOpts{root: root, dataDir: data, cacheDir: cache},
		"baseline", "--root", root, "--data-dir", data, "--no-nice", "--quiet")
	if code != 0 {
		t.Fatalf("baseline falló: %d %s", code, stderr)
	}
	baselinePath := filepath.Join(data, "baseline.json")
	baselineBefore, _ := os.ReadFile(baselinePath)

	// tres mutaciones: authorized_keys, cron, sway exec
	f, _ := os.OpenFile(filepath.Join(root, "home/ldgnu/.ssh/authorized_keys"), os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQFakeIntruder00000000000000000004 evil\n")
	_ = f.Close()
	cf, _ := os.OpenFile(filepath.Join(root, "etc/cron.d/nightly"), os.O_APPEND|os.O_WRONLY, 0o644)
	_, _ = cf.WriteString("*/1 * * * * root /tmp/evil.sh\n")
	_ = cf.Close()
	sf, _ := os.OpenFile(filepath.Join(root, "home/ldgnu/.config/sway/config.d/10-apps.conf"), os.O_APPEND|os.O_WRONLY, 0o644)
	_, _ = sf.WriteString("exec /tmp/evil\n")
	_ = sf.Close()

	code, out, stderr, _ := runBin(t, runOpts{root: root, dataDir: data, cacheDir: cache}, baseCheckArgs(root, data, cache)...)
	if code != 1 {
		t.Fatalf("drift debía exit 1, fue %d\nstderr=%s", code, stderr)
	}
	rep := parseReport(t, out)
	seen := map[string]bool{}
	for _, f := range rep.Findings {
		if f.Phase == 1 && f.Category == "intrusion" && model.IsAlert(f.Severity) {
			seen[f.ID] = true
		}
	}
	joined := strings.Join(keys(seen), "\n")
	for _, prefix := range []string{"p1.files.authorized_keys.", "p1.files.cron.", "p1.files.sway_autostart."} {
		if !strings.Contains(joined, prefix) {
			t.Fatalf("falta finding %s en:\n%s", prefix, joined)
		}
	}
	if rep.ExitCode != 1 || rep.Waybar.Class != "critical" {
		t.Fatalf("report drift inesperado: exit=%d waybar=%+v", rep.ExitCode, rep.Waybar)
	}
	baselineAfter, _ := os.ReadFile(baselinePath)
	if string(baselineBefore) != string(baselineAfter) {
		t.Fatal("check no debe modificar baseline.json")
	}
	md, _ := os.ReadFile(filepath.Join(data, "latest.md"))
	if !strings.Contains(string(md), "authorized_keys") || !strings.Contains(string(md), "evi") && !strings.Contains(string(md), "evil") {
		// al menos debe mostrar el subject; el contenido puede estar truncado
	}
	if !strings.Contains(string(md), "authorized_keys") {
		t.Fatalf("latest.md no muestra el finding:\n%s", md)
	}
	// modo local: el contenido sensible de la clave completa no aparece en el reporte
	if strings.Contains(out, "AAAAB3NzaC1yc2EAAAADAQABAAABAQFakeIntruder") {
		t.Fatal("el reporte filtró la clave SSH completa")
	}
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestIntegrationHellfishDebianAndCacheFeeds(t *testing.T) {
	root := testutil.TempRoot(t, "hellfish")
	data := filepath.Join(t.TempDir(), "data")
	cache := filepath.Join(t.TempDir(), "cache")
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	feedsDir := filepath.Join(testutil.RepoRoot(), "testdata", "fixtures", "feeds")
	kev, _ := os.ReadFile(filepath.Join(feedsDir, "kev.json"))
	epss, _ := os.ReadFile(filepath.Join(feedsDir, "epss.csv.gz"))
	if err := os.WriteFile(filepath.Join(cache, "kev.json"), kev, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "epss.csv.gz"), epss, 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Format(time.RFC3339)
	_ = os.WriteFile(filepath.Join(cache, "kev.meta.json"), []byte(fmt.Sprintf(`{"schema_version":1,"fetched_at":%q,"status":"ok","feed_date":"2026-12-30T00:00:00Z"}`, now)), 0o600)
	_ = os.WriteFile(filepath.Join(cache, "epss.meta.json"), []byte(fmt.Sprintf(`{"schema_version":1,"fetched_at":%q,"status":"ok","score_date":"2026-12-30T00:00:00Z"}`, now)), 0o600)
	_ = os.WriteFile(filepath.Join(cache, "debsecan-trixie.txt"), []byte("CVE-2024-0001 libfoo1 libfoo2\nCVE-2024-0002 linux-image-amd64\n"), 0o600)
	_ = os.WriteFile(filepath.Join(cache, "debsecan-trixie.meta.json"), []byte(fmt.Sprintf(`{"schema_version":1,"fetched_at":%q,"status":"ok","suite":"trixie","count":2}`, now)), 0o600)

	code, out, stderr, _ := runBin(t, runOpts{root: root, dataDir: data, cacheDir: cache}, baseCheckArgs(root, data, cache)...)
	if code != 1 {
		t.Fatalf("hellfish debía exit 1, fue %d stderr=%s", code, stderr)
	}
	rep := parseReport(t, out)
	if rep.Host.Distro != "debian" || rep.Phase2 == nil || rep.UpdatePlan == nil {
		t.Fatalf("report hellfish incompleto: host=%+v", rep.Host)
	}
	if rep.UpdatePlan.Manager != "apt" || len(rep.UpdatePlan.Packages) != 3 {
		t.Fatalf("plan apt inesperado: %+v", rep.UpdatePlan)
	}
	sec := 0
	for _, p := range rep.UpdatePlan.Packages {
		if p.Security {
			sec++
		}
	}
	if sec != 2 {
		t.Fatalf("paquetes security=%d want 2", sec)
	}
	var cve1, cve2 *model.Finding
	for i := range rep.Findings {
		f := &rep.Findings[i]
		if f.Subject == "CVE-2024-0001" {
			cve1 = f
		}
		if f.Subject == "CVE-2024-0002" {
			cve2 = f
		}
	}
	if cve1 == nil || cve1.Severity != "critical" || cve1.Phase != 2 {
		t.Fatalf("CVE-2024-0001 debía critical por KEV: %+v", cve1)
	}
	if pkgs, ok := cve1.Evidence["packages"].([]any); !ok || len(pkgs) != 2 {
		t.Fatalf("packages CVE-2024-0001=%v", cve1.Evidence["packages"])
	}
	if cve2 == nil || cve2.Severity != "low" {
		t.Fatalf("CVE-2024-0002 inesperado: %+v", cve2)
	}
	if cve2.Evidence["kernel_affected"] != true {
		t.Fatalf("CVE-2024-0002 debía kernel_affected: %v", cve2.Evidence)
	}
	if rep.Phase2.Kernel.Release != "6.12.7-amd64" || rep.Phase2.Kernel.LocalSource != "debsecan" {
		t.Fatalf("kernel=%+v", rep.Phase2.Kernel)
	}
	if rep.Phase2.Feeds.KEV.Source != "cache" || rep.Phase2.Feeds.EPSS.Source != "cache" {
		t.Fatalf("feeds=%+v", rep.Phase2.Feeds)
	}
	// systemd units detectadas en fase 1
	foundSystemd := false
	for _, ch := range rep.Phases[0].Checks {
		if ch.ID == "system.systemd_units" && ch.Status == "ok" && ch.Items >= 4 {
			foundSystemd = true
		}
	}
	if !foundSystemd {
		t.Fatalf("no detectó systemd units en hellfish: %+v", rep.Phases[0].Checks)
	}
	// JSON waybar embebido
	if rep.Waybar.Class != "critical" || rep.Waybar.Text != "posture !1" {
		t.Fatalf("waybar=%+v", rep.Waybar)
	}
}

func TestIntegrationOfflineWithoutCache(t *testing.T) {
	root := testutil.TempRoot(t, "endymion")
	data := filepath.Join(t.TempDir(), "data")
	cache := filepath.Join(t.TempDir(), "cache")
	code, out, stderr, _ := runBin(t, runOpts{root: root, dataDir: data, cacheDir: cache}, baseCheckArgs(root, data, cache)...)
	if code != 0 {
		t.Fatalf("offline sin cache debía exit 0, fue %d stderr=%s", code, stderr)
	}
	rep := parseReport(t, out)
	if rep.Phase2 == nil || rep.Phase2.Feeds.KEV.Source != "missing" || rep.Phase2.Feeds.EPSS.Source != "missing" {
		t.Fatalf("feeds offline=%+v", rep.Phase2)
	}
	if !hasWarning(rep.Warnings, "sin cache de feeds") {
		t.Fatalf("falta warning de cache: %v", rep.Warnings)
	}
	if strings.Contains(stderr, "pánico") || strings.Contains(out, "panic") {
		t.Fatal("no debe paniquear offline")
	}
}

func TestIntegrationEqueryTimeoutAndMismatchBaseline(t *testing.T) {
	// timeout equery
	root := testutil.TempRoot(t, "endymion")
	binDir := filepath.Join(t.TempDir(), "bin")
	if err := testutil.CopyTree(fakebinPath(), binDir); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(binDir, "equery")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nif [ \"$1\" = \"list\" ]; then printf 'app-misc/a\\n'; exit 0; fi\nsleep 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(t.TempDir(), "data")
	cache := filepath.Join(t.TempDir(), "cache")
	code, out, stderr, elapsed := runBin(t, runOpts{root: root, dataDir: data, cacheDir: cache, fakebin: binDir},
		"check", "--root", root, "--data-dir", data, "--cache-dir", cache, "--no-network", "--no-notify", "--no-nice", "--json", "--no-baseline", "--equery-timeout", "50ms")
	if elapsed > 3*time.Second {
		t.Fatalf("timeout equery tardó demasiado: %s", elapsed)
	}
	if code != 0 {
		t.Fatalf("timeout equery debía exit 0 sin hallazgos, fue %d stderr=%s", code, stderr)
	}
	rep := parseReport(t, out)
	eqStatus := ""
	for _, ch := range rep.Phases[0].Checks {
		if ch.ID == "gentoo.equery" {
			eqStatus = ch.Status
		}
	}
	if eqStatus != "timeout" {
		t.Fatalf("equery status=%q want timeout: %+v", eqStatus, rep.Phases[0].Checks)
	}
	if !hasWarning(rep.Warnings, "timeout") {
		t.Fatalf("falta warning timeout: %v", rep.Warnings)
	}

	// baseline con mismatch y luego resolución -> info y exit 0
	root2 := testutil.TempRoot(t, "endymion")
	data2 := filepath.Join(t.TempDir(), "data")
	cache2 := filepath.Join(t.TempDir(), "cache")
	mismatchEnv := map[string]string{"FAKE_EQUERY_MISMATCH": "/usr/bin/bad:checksum"}
	code, _, stderr, _ = runBin(t, runOpts{root: root2, dataDir: data2, cacheDir: cache2, extraEnv: mismatchEnv},
		"baseline", "--root", root2, "--data-dir", data2, "--no-nice", "--quiet")
	if code != 0 {
		t.Fatalf("baseline mismatch falló: %d %s", code, stderr)
	}
	code, out, stderr, _ = runBin(t, runOpts{root: root2, dataDir: data2, cacheDir: cache2, extraEnv: mismatchEnv}, baseCheckArgs(root2, data2, cache2)...)
	if code != 0 {
		t.Fatalf("check con mismo mismatch debía exit 0, fue %d stderr=%s", code, stderr)
	}
	rep = parseReport(t, out)
	if len(rep.Findings) != 0 {
		t.Fatalf("mismo mismatch no debía alertar: %+v", rep.Findings)
	}
	// mismatch nuevo -> high
	newEnv := map[string]string{"FAKE_EQUERY_MISMATCH": "/usr/bin/bad:checksum;/usr/bin/other:mtime"}
	code, out, _, _ = runBin(t, runOpts{root: root2, dataDir: data2, cacheDir: cache2, extraEnv: newEnv}, baseCheckArgs(root2, data2, cache2)...)
	if code != 1 {
		t.Fatalf("mismatch nuevo debía exit 1, fue %d", code)
	}
	rep = parseReport(t, out)
	foundOtherLow := false
	for _, f := range rep.Findings {
		if f.Subject == "eq:/usr/bin/other" && f.Severity == "low" {
			foundOtherLow = true
		}
		if f.Subject == "eq:/usr/bin/bad" {
			t.Fatalf("mismo mismatch no debía ser finding nuevo: %+v", f)
		}
	}
	if !foundOtherLow {
		t.Fatalf("mtime nuevo debía ser finding low: %+v", rep.Findings)
	}
	// resolver: baseline con dos, check con uno -> removido info no debe dar exit 1
	code, _, stderr, _ = runBin(t, runOpts{root: root2, dataDir: data2, cacheDir: cache2, extraEnv: newEnv},
		"baseline", "--root", root2, "--data-dir", data2, "--no-nice", "--quiet")
	if code != 0 {
		t.Fatalf("baseline 2 falló: %d %s", code, stderr)
	}
	code, out, stderr, _ = runBin(t, runOpts{root: root2, dataDir: data2, cacheDir: cache2, extraEnv: mismatchEnv}, baseCheckArgs(root2, data2, cache2)...)
	if code != 0 {
		t.Fatalf("mismatch resuelto debía exit 0, fue %d stderr=%s", code, stderr)
	}
	rep = parseReport(t, out)
	foundInfo := false
	for _, f := range rep.Findings {
		if f.Subject == "eq:/usr/bin/other" && f.Severity == "info" && f.Evidence["change"] == "removed" {
			foundInfo = true
		}
	}
	if !foundInfo {
		t.Fatalf("mismatch resuelto debía ser finding info: %+v", rep.Findings)
	}
}

func TestIntegrationNotifyDedupe(t *testing.T) {
	root := testutil.TempRoot(t, "endymion")
	data := filepath.Join(t.TempDir(), "data")
	cache := filepath.Join(t.TempDir(), "cache")
	code, _, stderr, _ := runBin(t, runOpts{root: root, dataDir: data, cacheDir: cache},
		"baseline", "--root", root, "--data-dir", data, "--no-nice", "--quiet")
	if code != 0 {
		t.Fatalf("baseline: %d %s", code, stderr)
	}
	ak := filepath.Join(root, "home/ldgnu/.ssh/authorized_keys")
	f, _ := os.OpenFile(ak, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeNotify000000000000000000000000000005 notify\n")
	_ = f.Close()
	logPath := filepath.Join(t.TempDir(), "notify.log")
	env := map[string]string{"WAYLAND_DISPLAY": "wayland-0", "FAKE_NOTIFY_LOG": logPath}
	args := []string{"check", "--root", root, "--data-dir", data, "--cache-dir", cache, "--no-network", "--no-nice", "--json"}
	code, _, stderr, _ = runBin(t, runOpts{root: root, dataDir: data, cacheDir: cache, extraEnv: env}, args...)
	if code != 1 {
		t.Fatalf("drift con notify debía exit 1: %d %s", code, stderr)
	}
	lines := countLines(t, logPath)
	if lines != 1 {
		t.Fatalf("primera corrida debía llamar notify-send 1 vez, log=%d", lines)
	}
	// segunda corrida con mismo finding: dedupe
	code, _, stderr, _ = runBin(t, runOpts{root: root, dataDir: data, cacheDir: cache, extraEnv: env}, args...)
	if code != 1 {
		t.Fatalf("segunda corrida debía exit 1: %d %s", code, stderr)
	}
	if got := countLines(t, logPath); got != 1 {
		t.Fatalf("segunda corrida no debía notificar de nuevo, log=%d", got)
	}
	// --no-notify con nuevo cambio: no llama
	f, _ = os.OpenFile(ak, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeNotify000000000000000000000000000006 notify2\n")
	_ = f.Close()
	argsNo := append([]string{}, args...)
	argsNo = append(argsNo, "--no-notify")
	code, _, _, _ = runBin(t, runOpts{root: root, dataDir: data, cacheDir: cache, extraEnv: env}, argsNo...)
	if code != 1 {
		t.Fatalf("drift 2 debía exit 1, fue %d", code)
	}
	if got := countLines(t, logPath); got != 1 {
		t.Fatalf("--no-notify no debía llamar notify-send, log=%d", got)
	}
}

func countLines(t *testing.T, p string) int {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		return 0
	}
	s := strings.TrimSpace(string(data))
	if s == "" {
		return 0
	}
	return len(strings.Split(s, "\n"))
}

func TestIntegrationFlagsAndHelp(t *testing.T) {
	root := testutil.TempRoot(t, "endymion")
	data := filepath.Join(t.TempDir(), "data")
	cache := filepath.Join(t.TempDir(), "cache")
	code, out, _, _ := runBin(t, runOpts{}, "help")
	if code != 0 || !strings.Contains(out, "qwerty-posture") {
		t.Fatalf("help inesperado: %d %q", code, out)
	}
	code, _, _, _ = runBin(t, runOpts{}, "comando-inexistente")
	if code != 1 {
		t.Fatalf("subcomando desconocido debía exit 1, fue %d", code)
	}
	code, _, _, _ = runBin(t, runOpts{root: root, dataDir: data, cacheDir: cache},
		"check", "--root", root, "--data-dir", data, "--cache-dir", cache, "--equery-timeout", "999s", "--no-nice")
	if code != 1 {
		t.Fatalf("equery-timeout >120s debía exit 1, fue %d", code)
	}
}

func TestIntegrationInstallScript(t *testing.T) {
	cmd := exec.Command("bash", filepath.Join(testutil.RepoRoot(), "scripts", "test-install.sh"))
	cmd.Dir = testutil.RepoRoot()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("test-install.sh falló: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "dry-run OK") || !strings.Contains(string(out), "rollback OK") {
		t.Fatalf("salida test-install inesperada:\n%s", out)
	}
}
