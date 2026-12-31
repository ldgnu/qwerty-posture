package vuln_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/env"
	"github.com/ldgnu/qwerty-posture/internal/feeds"
	"github.com/ldgnu/qwerty-posture/internal/guard"
	"github.com/ldgnu/qwerty-posture/internal/model"
	"github.com/ldgnu/qwerty-posture/internal/testutil"
	"github.com/ldgnu/qwerty-posture/internal/vuln"
)

func TestCheckGLSA(t *testing.T) {
	// sin GLSAs
	r := &testutil.FakeRunner{Handler: func(ctx context.Context, name string, args []string) (guard.Result, error) {
		return guard.Result{Stdout: []byte("This system is not affected by any of the following GLSAs.\n")}, nil
	}}
	info, items, warns := vuln.CheckGLSA(context.Background(), r)
	if info.Status != "ok" || len(info.Affected) != 0 || len(items) != 0 || len(warns) != 0 {
		t.Fatalf("glsa vacío: %+v items=%d warns=%v", info, len(items), warns)
	}
	// 2 GLSAs con prefijo/ruido y dump con CVEs
	r2 := &testutil.FakeRunner{Handler: func(ctx context.Context, name string, args []string) (guard.Result, error) {
		if args[0] == "-t" {
			return guard.Result{Stdout: []byte("This system is affected by the following GLSAs:\n  GLSA-202412-01\n202401-02\nruido\nGLSA-202401-02\n")}, nil
		}
		if args[0] == "-d" {
			id := args[1]
			return guard.Result{Stdout: []byte("GLSA " + id + "\nAffected: sys-apps/foo\nReferences:\nCVE-2024-0001 CVE-2024-0002\n")}, nil
		}
		return guard.Result{}, nil
	}}
	info2, items2, warns2 := vuln.CheckGLSA(context.Background(), r2)
	if info2.Status != "ok" || len(info2.Affected) != 2 || info2.Affected[0] != "GLSA-202401-02" || info2.Affected[1] != "GLSA-202412-01" {
		t.Fatalf("glsa afectadas: %+v warns=%v", info2, warns2)
	}
	if len(items2) != 2 || len(items2[0].CVEs) != 2 || items2[0].CVEs[0] != "CVE-2024-0001" {
		t.Fatalf("items glsa: %+v", items2)
	}
	if len(items2[0].Packages) == 0 || items2[0].Packages[0] != "sys-apps/foo" {
		t.Fatalf("packages glsa: %+v", items2[0].Packages)
	}
	// dump falla -> GLSA sin CVEs + warning
	r3 := &testutil.FakeRunner{Handler: func(ctx context.Context, name string, args []string) (guard.Result, error) {
		if args[0] == "-t" {
			return guard.Result{Stdout: []byte("GLSA-202405-01")}, nil
		}
		return guard.Result{ExitCode: 1}, nil
	}}
	_, items3, warns3 := vuln.CheckGLSA(context.Background(), r3)
	if len(items3) != 1 || items3[0].DumpOK || len(warns3) == 0 {
		t.Fatalf("dump fallido: %+v warns=%v", items3, warns3)
	}
	// binario ausente
	r4 := &testutil.FakeRunner{Missing: map[string]bool{"glsa-check": true}}
	info4, _, warns4 := vuln.CheckGLSA(context.Background(), r4)
	if info4.Status != "skipped" || info4.Reason != "not_found" || len(warns4) == 0 {
		t.Fatalf("glsa ausente: %+v warns=%v", info4, warns4)
	}
	// timeout por contexto
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	r5 := &testutil.FakeRunner{Handler: func(ctx context.Context, name string, args []string) (guard.Result, error) {
		<-ctx.Done()
		return guard.Result{TimedOut: true}, ctx.Err()
	}}
	info5, _, _ := vuln.CheckGLSA(ctx, r5)
	if info5.Status != "timeout" {
		t.Fatalf("glsa timeout: %+v", info5)
	}
}

func TestParseDebsecanAndRun(t *testing.T) {
	data := []byte("# comment\nCVE-2024-0001 libfoo1 libfoo2\nTEMP-ABCD-1234 libbar\nDSA-1234-1 pkg1\nbasura sin id\n\nCVE-2024-0001 libfoo3\n")
	entries, ignored := vuln.ParseDebsecan(data)
	if ignored != 1 {
		t.Fatalf("ignored=%d want 1", ignored)
	}
	if len(entries) != 3 {
		t.Fatalf("entries=%+v", entries)
	}
	var cve1 []string
	for _, e := range entries {
		if e.ID == "CVE-2024-0001" {
			cve1 = e.Packages
		}
	}
	if strings.Join(cve1, ",") != "libfoo1,libfoo2,libfoo3" {
		t.Fatalf("packages cve1=%v", cve1)
	}
	// vacío válido
	if e, ig := vuln.ParseDebsecan([]byte("")); len(e) != 0 || ig != 0 {
		t.Fatalf("vacío: %v %d", e, ig)
	}
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	cache := t.TempDir()
	// offline sin cache
	_, info, warns, ok := vuln.RunDebsecan(context.Background(), &testutil.FakeRunner{}, cache, "trixie", true, now)
	if ok || info.Status != "skipped" || len(warns) == 0 {
		t.Fatalf("offline sin cache: ok=%v info=%+v warns=%v", ok, info, warns)
	}
	// network con fake runner escribe cache
	runner := &testutil.FakeRunner{Handler: func(ctx context.Context, name string, args []string) (guard.Result, error) {
		return guard.Result{Stdout: data}, nil
	}}
	entries2, info2, _, ok2 := vuln.RunDebsecan(context.Background(), runner, cache, "trixie", false, now)
	if !ok2 || info2.Source != "network" || info2.Count != 3 {
		t.Fatalf("debsecan network: ok=%v info=%+v", ok2, info2)
	}
	if len(entries2) != 3 {
		t.Fatalf("entries2=%v", entries2)
	}
	if _, err := os.Stat(filepath.Join(cache, "debsecan-trixie.txt")); err != nil {
		t.Fatal("no guardó cache debsecan")
	}
	// cache fresca offline
	_, info3, _, ok3 := vuln.RunDebsecan(context.Background(), runner, cache, "trixie", true, now)
	if !ok3 || info3.Source != "cache" || info3.Count != 3 {
		t.Fatalf("debsecan cache: ok=%v info=%+v", ok3, info3)
	}
	// exit !=0 con stdout vacío conserva cache vieja
	now2 := now.Add(30 * time.Hour)
	runnerFail := &testutil.FakeRunner{Handler: func(ctx context.Context, name string, args []string) (guard.Result, error) {
		return guard.Result{ExitCode: 1}, nil
	}}
	e4, info4, warns4, ok4 := vuln.RunDebsecan(context.Background(), runnerFail, cache, "trixie", false, now2)
	if !ok4 || info4.Source != "cache" || len(e4) != 3 || len(warns4) == 0 {
		t.Fatalf("debsecan fallo debía usar cache: ok=%v info=%+v warns=%v", ok4, info4, warns4)
	}
	// exit !=0 con stdout usa salida con warning
	runnerPartial := &testutil.FakeRunner{Handler: func(ctx context.Context, name string, args []string) (guard.Result, error) {
		return guard.Result{ExitCode: 2, Stdout: []byte("CVE-2025-0001 pkgx\n")}, nil
	}}
	_, info5, warns5, ok5 := vuln.RunDebsecan(context.Background(), runnerPartial, t.TempDir(), "trixie", false, now)
	if !ok5 || info5.Count != 1 || len(warns5) == 0 {
		t.Fatalf("debsecan exit parcial: ok=%v info=%+v warns=%v", ok5, info5, warns5)
	}
}

func TestParseAptUpgradable(t *testing.T) {
	data := []byte(strings.Join([]string{
		"Listing...",
		"firefox/trixie-security 128.2 amd64 [upgradable from: 128.1]",
		"foo/trixie-updates 2.0 amd64 [upgradable from: 1.9]",
		"bar/trixie 1.1 amd64",
		"linea rara",
		"",
	}, "\n"))
	pkgs := vuln.ParseAptUpgradable(data)
	if len(pkgs) != 3 {
		t.Fatalf("pkgs=%+v", pkgs)
	}
	if !pkgs[0].Security || pkgs[0].Name != "firefox" || pkgs[0].OldVersion != "128.1" || pkgs[0].NewVersion != "128.2" {
		t.Fatalf("pkg0=%+v", pkgs[0])
	}
	if pkgs[1].Security || pkgs[2].OldVersion != "" {
		t.Fatalf("pkgs=%+v", pkgs)
	}
	// apt ausente
	r := &testutil.FakeRunner{Missing: map[string]bool{"apt": true}}
	if _, warns, ok := vuln.RunApt(context.Background(), r); ok || len(warns) == 0 {
		t.Fatalf("apt ausente debía degradar: ok=%v warns=%v", ok, warns)
	}
	// apt ok
	r2 := &testutil.FakeRunner{Handler: func(ctx context.Context, name string, args []string) (guard.Result, error) {
		if len(args) == 2 && args[0] == "list" && args[1] == "--upgradable" {
			return guard.Result{Stdout: data}, nil
		}
		return guard.Result{ExitCode: 1}, nil
	}}
	pkgs2, _, ok2 := vuln.RunApt(context.Background(), r2)
	if !ok2 || len(pkgs2) != 3 {
		t.Fatalf("RunApt ok=%v pkgs=%v", ok2, pkgs2)
	}
}

func TestKernelInfoKEVAndLocalSource(t *testing.T) {
	doc := &feeds.KEVDocument{Vulnerabilities: []feeds.KEVEntry{
		{CVEID: "CVE-2024-9999", VendorProject: "Linux", Product: "Kernel", DateAdded: "2024-03-10"},
		{CVEID: "CVE-2024-8888", VendorProject: "Linux Kernel", Product: "x", DateAdded: "2024-05-01"},
		{CVEID: "CVE-2024-0001", VendorProject: "Acme", Product: "Widget", DateAdded: "2024-01-01"},
	}}
	count, cves, latest := vuln.KEVKernelEntries(doc)
	if count != 2 || len(cves) != 2 || latest != "2024-05-01" {
		t.Fatalf("kev kernel count=%d cves=%v latest=%s", count, cves, latest)
	}
	info, warns := vuln.BuildKernelInfo("6.12.7", "debsecan", []string{"CVE-2024-0002"}, doc)
	if info.LocalSource != "debsecan" || len(info.CVEs) != 1 || info.KEVKernelEntries != 2 || len(warns) != 0 {
		t.Fatalf("kernel con fuente: %+v warns=%v", info, warns)
	}
	// sin fuente local: sin findings inventados, warning informativo
	info2, warns2 := vuln.BuildKernelInfo("6.12.7", "none", nil, doc)
	if info2.LocalSource != "none" || len(info2.CVEs) != 0 || info2.KEVKernelEntries != 2 || len(warns2) == 0 {
		t.Fatalf("kernel sin fuente: %+v warns=%v", info2, warns2)
	}
}

func TestPrioritizeSeverityAndSort(t *testing.T) {
	data := vuln.IntelData{
		KEV: map[string]feeds.KEVEntry{
			"CVE-2024-0001": {CVEID: "CVE-2024-0001", DateAdded: "2024-02-01", KnownRansomwareCampaignUse: "Known"},
		},
		EPSS: map[string]feeds.EPSSEntry{
			"CVE-2024-0002": {CVE: "CVE-2024-0002", Score: 0.50, HasScore: true, Percentile: 0.90, HasPercentile: true},
			"CVE-2024-0003": {CVE: "CVE-2024-0003", Score: 0.02, HasScore: true, Percentile: 0.30, HasPercentile: true},
			"CVE-2024-0004": {CVE: "CVE-2024-0004", Score: 0.005, HasScore: true, Percentile: 0.10, HasPercentile: true},
		},
		KEVAvailable:  true,
		EPSSAvailable: true,
	}
	sev, intel := vuln.SeverityForCVE("CVE-2024-0001", data)
	if sev != "critical" || !intel.KEV || !intel.Ransomware || intel.KEVDateAdded != "2024-02-01" {
		t.Fatalf("KEV critical: sev=%s intel=%+v", sev, intel)
	}
	if sev, _ := vuln.SeverityForCVE("CVE-2024-0002", data); sev != "high" {
		t.Fatalf("epss .5 => %s", sev)
	}
	if sev, _ := vuln.SeverityForCVE("CVE-2024-0003", data); sev != "medium" {
		t.Fatalf("epss .02 => %s", sev)
	}
	if sev, _ := vuln.SeverityForCVE("CVE-2024-0004", data); sev != "low" {
		t.Fatalf("epss .005 => %s", sev)
	}
	if sev, _ := vuln.SeverityForCVE("CVE-2099-9999", data); sev != "low" {
		t.Fatalf("feed EPSS disponible sin fila => low, fue %s", sev)
	}
	noFeeds := vuln.IntelData{KEV: map[string]feeds.KEVEntry{}, EPSS: map[string]feeds.EPSSEntry{}}
	if sev, _ := vuln.SeverityForCVE("CVE-2099-9999", noFeeds); sev != "medium" {
		t.Fatalf("sin feeds => medium, fue %s", sev)
	}
	findings := []model.Finding{
		{Subject: "CVE-2024-0004", Severity: "low", Evidence: map[string]any{"kev": false, "epss": 0.005}},
		{Subject: "CVE-2024-0002", Severity: "high", Evidence: map[string]any{"kev": false, "epss": 0.50}},
		{Subject: "CVE-2024-0003", Severity: "medium", Evidence: map[string]any{"kev": false, "epss": 0.02}},
		{Subject: "CVE-2024-0001", Severity: "critical", Evidence: map[string]any{"kev": true, "epss": 0.1}},
	}
	vuln.SortPhase2Findings(findings)
	if findings[0].Subject != "CVE-2024-0001" || findings[1].Subject != "CVE-2024-0002" || findings[2].Subject != "CVE-2024-0003" || findings[3].Subject != "CVE-2024-0004" {
		t.Fatalf("orden inesperado: %v", []string{findings[0].Subject, findings[1].Subject, findings[2].Subject, findings[3].Subject})
	}
}

func TestVulnFoxOptionalAndNoKeyLeak(t *testing.T) {
	t.Setenv("VULNFOX_KEY", "")
	vf := &vuln.VulnFox{Runner: &testutil.FakeRunner{}}
	if vf.Available() {
		t.Fatal("sin clave no debe estar disponible")
	}
	t.Setenv("VULNFOX_KEY", "super-secret-key-123")
	r := &testutil.FakeRunner{Handler: func(ctx context.Context, name string, args []string) (guard.Result, error) {
		if name != "vulnfox" {
			t.Errorf("binario inesperado %s", name)
		}
		return guard.Result{Stdout: []byte(`{"CVE-2024-0001":{"severity":"high","summary":"x"}}`)}, nil
	}}
	vf2 := &vuln.VulnFox{Runner: r, Timeout: time.Second}
	if !vf2.Available() {
		t.Fatal("con clave y binario debía estar disponible")
	}
	res, err := vf2.Enrich(context.Background(), []string{"CVE-2024-0001"})
	if err != nil || res["CVE-2024-0001"].Severity != "high" {
		t.Fatalf("enrich: %v %+v", err, res)
	}
	// fallo no bloquea ni filtra clave
	rFail := &testutil.FakeRunner{Handler: func(ctx context.Context, name string, args []string) (guard.Result, error) {
		return guard.Result{ExitCode: 1, Stderr: []byte("boom")}, nil
	}}
	vf3 := &vuln.VulnFox{Runner: rFail, Timeout: time.Second}
	_, err = vf3.Enrich(context.Background(), []string{"CVE-2024-0001"})
	if err == nil {
		t.Fatal("esperaba error de enriquecimiento")
	}
	if strings.Contains(err.Error(), "super-secret-key") {
		t.Fatal("la clave se filtró en el error")
	}
	// timeout
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	rSlow := &testutil.FakeRunner{Handler: func(ctx context.Context, name string, args []string) (guard.Result, error) {
		<-ctx.Done()
		return guard.Result{TimedOut: true}, ctx.Err()
	}}
	vf4 := &vuln.VulnFox{Runner: rSlow, Timeout: 50 * time.Millisecond}
	if _, err := vf4.Enrich(ctx, []string{"CVE-2024-0001"}); err == nil {
		t.Fatal("esperaba timeout")
	}
}

func TestRunDebianFallbackApt(t *testing.T) {
	osr := env.ParseOSRelease([]byte("ID=debian\nVERSION_ID=13\nVERSION_CODENAME=trixie\n"))
	aptOut := "Listing...\nfirefox/trixie-security 128.2 amd64 [upgradable from: 128.1]\nfoo/trixie-updates 2.0 amd64 [upgradable from: 1.9]\n"
	runner := &testutil.FakeRunner{
		Missing: map[string]bool{"debsecan": true},
		Handler: func(ctx context.Context, name string, args []string) (guard.Result, error) {
			if name == "apt" {
				return guard.Result{Stdout: []byte(aptOut)}, nil
			}
			return guard.Result{}, nil
		},
	}
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	mgr := feeds.NewManager(t.TempDir(), func() time.Time { return now }, true, "test")
	res := vuln.Run(context.Background(), vuln.Options{
		OS: osr, Distro: env.DistroDebian, KernelRelease: "6.12.7-amd64",
		Runner: runner, CacheDir: t.TempDir(), NoNetwork: true, Feeds: mgr, Now: func() time.Time { return now },
	})
	if len(res.AptPackages) != 2 || res.AptPackages[0].Name != "firefox" || !res.AptPackages[0].Security {
		t.Fatalf("apt packages=%+v", res.AptPackages)
	}
	secFindings := 0
	for _, f := range res.Findings {
		if f.Phase == 2 && f.Subject == "firefox" && f.Severity == "medium" {
			secFindings++
		}
	}
	if secFindings != 1 {
		t.Fatalf("esperaba finding apt security para firefox: %+v", res.Findings)
	}
	if res.Phase2.Debsecan.Source != "apt" {
		t.Fatalf("debsecan info=%+v", res.Phase2.Debsecan)
	}
	if res.Phase2.Kernel.Release != "6.12.7-amd64" {
		t.Fatalf("kernel release=%+v", res.Phase2.Kernel)
	}
}
