package baseline_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/baseline"
	"github.com/ldgnu/qwerty-posture/internal/model"
	"github.com/ldgnu/qwerty-posture/internal/probe"
)

func itemRes(check string, items ...model.Item) probe.CheckResult {
	return probe.CheckResult{Check: check, Items: items, Status: probe.StatusOK}
}

func TestDiffAddedRemovedModifiedAndPreviews(t *testing.T) {
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	base := &model.Baseline{SchemaVersion: 1, Items: []model.Item{
		{Check: "files.authorized_keys", Key: "/home/u/.ssh/authorized_keys#sha256:old", Hash: "sha256:old", Meta: map[string]string{"path": "/home/u/.ssh/authorized_keys", "mode": "0600"}},
		{Check: "files.cron", Key: "/etc/cron.d/old", Hash: "sha256:oldcron", Meta: map[string]string{"mode": "0644"}},
		{Check: "files.sudoers", Key: "/etc/sudoers", Hash: "sha256:old", LineHashes: []string{model.HashString("a"), model.HashString("b")}, Meta: map[string]string{"mode": "0440"}},
		{Check: "gentoo.equery", Key: "eq:/usr/bin/oldmtime", Hash: model.HashString("mtime"), Meta: map[string]string{"reason": "mtime"}},
		{Check: "gentoo.equery", Key: "eq:/usr/bin/resolved", Hash: model.HashString("checksum"), Meta: map[string]string{"reason": "checksum"}},
		{Check: "system.users", Key: "user:old", Hash: "sha256:olduser", Meta: map[string]string{"uid": "1001", "login": "true"}},
		{Check: "system.modules", Key: "mod:oldmod", Hash: model.HashString("oldmod"), Meta: map[string]string{}},
	}}
	cur := []probe.CheckResult{
		itemRes("files.authorized_keys",
			model.Item{Check: "files.authorized_keys", Key: "/home/u/.ssh/authorized_keys#sha256:new", Hash: "sha256:new", Meta: map[string]string{"path": "/home/u/.ssh/authorized_keys", "mode": "0600", "key_type": "ssh-ed25519", "key_fp": "sha256:abc"}},
			model.Item{Check: "files.authorized_keys", Key: "/home/u/.ssh/authorized_keys#sha256:old", Hash: "sha256:old", Meta: map[string]string{"path": "/home/u/.ssh/authorized_keys", "mode": "0644"}},
		),
		itemRes("files.cron"),
		itemRes("files.sudoers", model.Item{
			Check: "files.sudoers", Key: "/etc/sudoers", Hash: "sha256:new",
			LineHashes: []string{model.HashString("a"), model.HashString("c")},
			Lines:      []string{"a", "c"},
			Meta:       map[string]string{"mode": "0440"},
		}),
		itemRes("gentoo.equery",
			model.Item{Check: "gentoo.equery", Key: "eq:/usr/bin/newchecksum", Hash: model.HashString("checksum"), Meta: map[string]string{"reason": "checksum"}},
			model.Item{Check: "gentoo.equery", Key: "eq:/usr/bin/oldmtime", Hash: model.HashString("checksum"), Meta: map[string]string{"reason": "checksum"}},
			model.Item{Check: "gentoo.equery", Key: "eq:/usr/bin/newmtime", Hash: model.HashString("mtime"), Meta: map[string]string{"reason": "mtime"}},
		),
		itemRes("system.users",
			model.Item{Check: "system.users", Key: "user:nologin", Hash: "h1", Meta: map[string]string{"uid": "200", "login": "false"}},
			model.Item{Check: "system.users", Key: "user:newlogin", Hash: "h2", Meta: map[string]string{"uid": "1002", "login": "true"}},
			model.Item{Check: "system.users", Key: "user:extra0", Hash: "h3", Meta: map[string]string{"uid": "0", "login": "true"}},
			model.Item{Check: "system.users", Key: "user:old", Hash: "h4", Meta: map[string]string{"uid": "1001", "login": "true", "shell": "/bin/sh"}},
		),
		itemRes("system.modules",
			model.Item{Check: "system.modules", Key: "mod:newmod", Hash: model.HashString("newmod")},
		),
	}
	findings, warns := baseline.Diff(base, cur, now)
	if len(warns) != 0 {
		t.Fatalf("warnings inesperados: %v", warns)
	}
	byKeyChange := map[string]model.Finding{}
	for _, f := range findings {
		byKeyChange[f.Subject+":"+f.Evidence["change"].(string)] = f
	}
	// Autorized key: nueva high, cambio de modo medium
	if f, ok := byKeyChange["/home/u/.ssh/authorized_keys#sha256:new:added"]; !ok || f.Severity != "high" {
		t.Fatalf("clave nueva debía ser high: %+v", f)
	} else if want := model.Fingerprint("files.authorized_keys", f.Subject, "added", "sha256:new", ""); f.Fingerprint != want {
		t.Fatalf("fingerprint=%q want %q", f.Fingerprint, want)
	}
	if f, ok := byKeyChange["/home/u/.ssh/authorized_keys#sha256:old:modified"]; !ok || f.Severity != "medium" {
		t.Fatalf("cambio de modo debía ser medium: %+v", f)
	}
	// cron removido medium
	if f, ok := byKeyChange["/etc/cron.d/old:removed"]; !ok || f.Severity != "medium" {
		t.Fatalf("cron removido debía ser medium: %+v", f)
	}
	// sudoers diff líneas
	sf := byKeyChange["/etc/sudoers:modified"]
	if sf.Severity != "high" || sf.Evidence["added_lines"].(int) != 1 || sf.Evidence["removed_lines"].(int) != 1 {
		t.Fatalf("sudoers modified mal: %+v", sf)
	}
	if sf.Evidence["line_preview"] != "c" {
		t.Fatalf("line_preview=%v want c", sf.Evidence["line_preview"])
	}
	// equery
	if f := byKeyChange["eq:/usr/bin/newchecksum:added"]; f.Severity != "high" {
		t.Fatalf("mismatch checksum debía ser high: %+v", f)
	}
	if f := byKeyChange["eq:/usr/bin/newmtime:added"]; f.Severity != "low" {
		t.Fatalf("mismatch mtime debía ser low: %+v", f)
	}
	if f := byKeyChange["eq:/usr/bin/oldmtime:modified"]; f.Severity != "high" {
		t.Fatalf("mtime->checksum debía ser high: %+v", f)
	}
	if f := byKeyChange["eq:/usr/bin/resolved:removed"]; f.Severity != "info" {
		t.Fatalf("mismatch resuelto debía ser info: %+v", f)
	}
	// usuarios
	if f := byKeyChange["user:nologin:added"]; f.Severity != "info" {
		t.Fatalf("usuario nologin info: %+v", f)
	}
	if f := byKeyChange["user:newlogin:added"]; f.Severity != "high" {
		t.Fatalf("usuario login high: %+v", f)
	}
	if f := byKeyChange["user:extra0:added"]; f.Severity != "critical" {
		t.Fatalf("uid0 extra critical: %+v", f)
	}
	if f := byKeyChange["user:old:modified"]; f.Severity != "medium" {
		t.Fatalf("usuario modificado medium: %+v", f)
	}
	// módulos low / removed info
	if f := byKeyChange["mod:newmod:added"]; f.Severity != "low" {
		t.Fatalf("módulo nuevo low: %+v", f)
	}
	if f := byKeyChange["mod:oldmod:removed"]; f.Severity != "info" {
		t.Fatalf("módulo removido info: %+v", f)
	}
	// orden: severidad descendente
	for i := 1; i < len(findings); i++ {
		if model.SeverityRank(findings[i-1].Severity) < model.SeverityRank(findings[i].Severity) {
			t.Fatalf("findings mal ordenados: %v", findings)
		}
	}
}

func TestDiffSkipsFailedProbeAndKeepsDirect(t *testing.T) {
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	base := &model.Baseline{SchemaVersion: 1, Items: []model.Item{
		{Check: "files.sudoers", Key: "/etc/sudoers", Hash: "sha256:x"},
	}}
	cur := []probe.CheckResult{
		{Check: "files.sudoers", Status: probe.StatusPermissionDenied, Items: []model.Item{}},
		{Check: "files.ld_preload", Status: probe.StatusOK, Items: []model.Item{}, Direct: []model.Finding{{
			ID: "p1.files.ld_preload.nonempty:/etc/ld.so.preload", Phase: 1, Severity: "high", Subject: "/etc/ld.so.preload",
		}}},
	}
	findings, warns := baseline.Diff(base, cur, now)
	if len(findings) != 1 || findings[0].Severity != "high" {
		t.Fatalf("debía quedar sólo el direct finding: %+v", findings)
	}
	if len(warns) == 0 {
		t.Fatal("esperaba warning por diff omitido")
	}
}

func TestDiffWithoutBaselineOnlyDirect(t *testing.T) {
	cur := []probe.CheckResult{itemRes("files.cron",
		model.Item{Check: "files.cron", Key: "/etc/crontab", Hash: "sha256:x"},
	)}
	findings, _ := baseline.Diff(nil, cur, time.Now())
	if len(findings) != 0 {
		t.Fatalf("sin baseline no debe alertar novedades: %+v", findings)
	}
}

func TestBaselineSaveLoadDeterministic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "baseline.json")
	b := &model.Baseline{SchemaVersion: 1, Hostname: "h", Distro: "gentoo", CreatedAt: "2026-12-31T09:00:00Z", Items: []model.Item{
		{Check: "system.users", Key: "user:b", Hash: "h2"},
		{Check: "files.cron", Key: "/etc/crontab", Hash: "h1"},
		{Check: "system.users", Key: "user:a", Hash: "h0"},
	}}
	if err := baseline.Save(path, b); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("permisos baseline=%o want 0600", st.Mode().Perm())
	}
	loaded, err := baseline.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Items[0].Check != "files.cron" || loaded.Items[1].Key != "user:a" {
		t.Fatalf("orden no determinista: %+v", loaded.Items)
	}
	if _, err := baseline.Load(filepath.Join(dir, "nope.json")); !errors.Is(err, baseline.ErrNotFound) {
		t.Fatalf("esperaba ErrNotFound, fue %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.json"), []byte(`{"schema_version":99,"items":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := baseline.Load(filepath.Join(dir, "bad.json")); !errors.Is(err, baseline.ErrIncompatible) {
		t.Fatalf("esperaba ErrIncompatible, fue %v", err)
	}
	if err := baseline.CopyFileAtomic(path, path+".bak"); err != nil {
		t.Fatal(err)
	}
}
