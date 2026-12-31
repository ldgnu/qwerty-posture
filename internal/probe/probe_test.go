package probe_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/baseline"
	"github.com/ldgnu/qwerty-posture/internal/env"
	"github.com/ldgnu/qwerty-posture/internal/guard"
	"github.com/ldgnu/qwerty-posture/internal/model"
	"github.com/ldgnu/qwerty-posture/internal/probe"
	"github.com/ldgnu/qwerty-posture/internal/testutil"
)

func newCtx(t *testing.T, root string) *probe.Ctx {
	t.Helper()
	fsys := env.NewRootFS(root)
	return &probe.Ctx{
		Context:       context.Background(),
		FS:            fsys,
		Home:          "/home/ldgnu",
		Clock:         testutil.NewFakeClock(time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)),
		Runner:        &testutil.FakeRunner{},
		Distro:        env.ParseOSRelease(mustRead(t, filepath.Join(root, "etc/os-release"))).Distro(),
		EqueryTimeout: 2 * time.Second,
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	return data
}

func TestProbeTextFileHashModeLinesSymlinkAndEACCES(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "etc", "sample")
	if err := os.WriteFile(p, []byte("# comentario\nlinea 1\r\n\nlinea 2\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	fsys := env.NewRootFS(root)
	item, status, err := probe.ProbeTextFile(fsys, "/etc/sample", "files.cron", true)
	if err != nil || status != probe.StatusOK {
		t.Fatalf("status=%q err=%v", status, err)
	}
	if len(item.LineHashes) != 2 || item.Meta["mode"] != "0640" {
		t.Fatalf("item inesperado: %+v", item)
	}
	if item.LineHashes[0] != model.HashString("linea 1") {
		t.Fatalf("hash línea inesperado: %v", item.LineHashes)
	}
	// cambio de contenido cambia hash
	_ = os.WriteFile(p, []byte("linea 1\nlinea 3\n"), 0o640)
	item2, _, _ := probe.ProbeTextFile(fsys, "/etc/sample", "files.cron", true)
	if item2.Hash == item.Hash {
		t.Fatal("hash debería cambiar con el contenido")
	}
	// binario no-UTF8 no paniquea
	_ = os.WriteFile(p, []byte{0xff, 0xfe, 0x00, '\n', 'a', '\n'}, 0o640)
	if _, status, err := probe.ProbeTextFile(fsys, "/etc/sample", "files.cron", true); err != nil || status != probe.StatusOK {
		t.Fatalf("binario falló: status=%s err=%v", status, err)
	}
	// absent
	if _, status, _ := probe.ProbeTextFile(fsys, "/etc/nope", "files.cron", true); status != "absent" {
		t.Fatalf("absent status=%q", status)
	}
	// symlink
	_ = os.WriteFile(filepath.Join(root, "etc", "real"), []byte("real\n"), 0o644)
	_ = os.Symlink("real", filepath.Join(root, "etc", "link"))
	li, status, err := probe.ProbeTextFile(fsys, "/etc/link", "files.cron", true)
	if err != nil || status != probe.StatusOK || li.Meta["link_target"] != "real" {
		t.Fatalf("symlink inesperado: %+v status=%s err=%v", li, status, err)
	}
	// EACCES con FakeFS
	ffs := testutil.NewFakeFS(root)
	ffs.Errors["/etc/sample"] = os.ErrPermission
	if _, status, _ := probe.ProbeTextFile(ffs, "/etc/sample", "files.cron", true); status != probe.StatusPermissionDenied {
		t.Fatalf("esperaba permission_denied, fue %q", status)
	}
}

func TestAuthorizedKeysProbeAndNoBase64Leak(t *testing.T) {
	root := testutil.TempRoot(t, "endymion")
	c := newCtx(t, root)
	res := probe.AuthorizedKeys(c)
	if res.Status != probe.StatusOK || len(res.Items) != 1 {
		t.Fatalf("items=%d status=%s", len(res.Items), res.Status)
	}
	it := res.Items[0]
	if it.Meta["key_type"] != "ssh-ed25519" || !strings.HasPrefix(it.Key, "/home/ldgnu/.ssh/authorized_keys#sha256:") {
		t.Fatalf("item inesperado: %+v", it)
	}
	if strings.Contains(it.Meta["comment"], "AAAAC3") {
		t.Fatal("no debe guardar base64 completo")
	}
	// agregar línea -> nueva key; comparar con Diff
	ak := filepath.Join(root, "home/ldgnu/.ssh/authorized_keys")
	f, err := os.OpenFile(ak, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQFakeKey00000000000000000000000003 otra\n")
	_ = f.Close()
	res2 := probe.AuthorizedKeys(c)
	base := &model.Baseline{SchemaVersion: 1, Items: res.Items}
	findings, _ := baseline.Diff(base, []probe.CheckResult{res2}, time.Now())
	if len(findings) != 1 || findings[0].Severity != "high" || findings[0].Evidence["change"] != "added" {
		t.Fatalf("esperaba finding added high: %+v", findings)
	}
}

func TestCronLocalDSudoersProbes(t *testing.T) {
	root := testutil.TempRoot(t, "endymion")
	c := newCtx(t, root)
	cron := probe.Cron(c)
	if cron.Status != probe.StatusOK || len(cron.Items) < 2 {
		t.Fatalf("cron items=%d status=%s", len(cron.Items), cron.Status)
	}
	local := probe.LocalD(c)
	if len(local.Items) != 1 || local.Items[0].Meta["mode"] != "0755" {
		t.Fatalf("local.d inesperado: %+v", local.Items)
	}
	// cambio de modo -> modified
	_ = os.Chmod(filepath.Join(root, "etc/local.d/foo.start"), 0o644)
	local2 := probe.LocalD(c)
	base := &model.Baseline{SchemaVersion: 1, Items: local.Items}
	findings, _ := baseline.Diff(base, []probe.CheckResult{local2}, time.Now())
	if len(findings) != 1 || findings[0].Evidence["change"] != "modified" || findings[0].Severity != "high" {
		t.Fatalf("modo local.d debía modified high: %+v", findings)
	}
	sudo := probe.Sudoers(c)
	if sudo.Status != probe.StatusOK || len(sudo.Items) != 1 {
		t.Fatalf("sudoers inesperado: %+v", sudo)
	}
	// EACCES en sudoers con FakeFS
	ffs := testutil.NewFakeFS(root)
	ffs.Errors["/etc/sudoers"] = os.ErrPermission
	c.FS = ffs
	res := probe.Sudoers(c)
	if res.Status != probe.StatusOK || len(res.Skipped) == 0 || res.Skipped[0].Reason != probe.StatusPermissionDenied {
		t.Fatalf("sudoers EACCES debía coverage permission_denied: %+v", res)
	}
}

func TestSwayAutostartIncludesAndCycle(t *testing.T) {
	root := testutil.TempRoot(t, "endymion")
	c := newCtx(t, root)
	res := probe.SwayAutostart(c)
	if res.Status != probe.StatusOK {
		t.Fatalf("status=%s warns=%v", res.Status, res.Warnings)
	}
	foundExec := false
	fileCount := 0
	for _, it := range res.Items {
		if strings.HasPrefix(it.Key, "sway.exec:") {
			foundExec = true
		} else {
			fileCount++
		}
	}
	if !foundExec || fileCount < 2 {
		t.Fatalf("esperaba archivos y exec items: files=%d exec=%v items=%+v", fileCount, foundExec, res.Items)
	}
	// include cíclico no cuelga
	cyclicRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cyclicRoot, "home/ldgnu/.config/sway"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(cyclicRoot, "home/ldgnu/.config/sway/config"), []byte("include config.d/*\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(cyclicRoot, "home/ldgnu/.config/sway/config.d"), 0o755)
	_ = os.WriteFile(filepath.Join(cyclicRoot, "home/ldgnu/.config/sway/config.d/a.conf"), []byte("include ../config\n"), 0o644)
	cc := newCtx(t, cyclicRoot)
	start := time.Now()
	cres := probe.SwayAutostart(cc)
	if time.Since(start) > 2*time.Second {
		t.Fatal("include cíclico tardó demasiado")
	}
	if cres.Status != probe.StatusOK {
		t.Fatalf("cycle status=%s", cres.Status)
	}
}

func TestLDPreloadSymlinkEscapeSkipsWithoutReadingHost(t *testing.T) {
	root := testutil.TempRoot(t, "symlink-escape")
	c := newCtx(t, root)
	res := probe.LDPreload(c)
	if len(res.Items) != 0 || len(res.Direct) != 0 {
		t.Fatalf("symlink fuera del root no debe leerse: items=%+v direct=%+v", res.Items, res.Direct)
	}
	if len(res.Skipped) == 0 || res.Skipped[0].Reason != probe.StatusPermissionDenied {
		t.Fatalf("debía registrar coverage permission_denied: %+v", res.Skipped)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("debía emitir aviso de permiso/skip")
	}
}

func TestLDPreloadDirectFinding(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	c := newCtx(t, root)
	_ = os.WriteFile(filepath.Join(root, "etc/ld.so.preload"), []byte(""), 0o644)
	res := probe.LDPreload(c)
	if len(res.Direct) != 0 {
		t.Fatalf("vacío no debe alertar: %+v", res.Direct)
	}
	_ = os.WriteFile(filepath.Join(root, "etc/ld.so.preload"), []byte("/tmp/evil.so\n"), 0o644)
	res2 := probe.LDPreload(c)
	if len(res2.Direct) != 1 || res2.Direct[0].Severity != "high" {
		t.Fatalf("no vacío debía finding direct high: %+v", res2.Direct)
	}
	_ = os.Remove(filepath.Join(root, "etc/ld.so.preload"))
	res3 := probe.LDPreload(c)
	if len(res3.Direct) != 0 || len(res3.Items) != 0 {
		t.Fatalf("ausente no debe generar nada: %+v", res3)
	}
}

func TestUsersAndModulesProbes(t *testing.T) {
	root := testutil.TempRoot(t, "endymion")
	c := newCtx(t, root)
	users := probe.Users(c)
	if users.Status != probe.StatusOK {
		t.Fatalf("users status=%s", users.Status)
	}
	byKey := map[string]model.Item{}
	for _, it := range users.Items {
		byKey[it.Key] = it
	}
	if byKey["user:ldgnu"].Meta["login"] != "true" || byKey["user:sshd"].Meta["login"] != "false" {
		t.Fatalf("login shells inesperados: %+v", byKey)
	}
	if _, ok := byKey["user:sync"]; !ok || byKey["user:sync"].Meta["login"] != "false" {
		t.Fatalf("sync debe ser no-login: %+v", byKey["user:sync"])
	}
	mods := probe.Modules(c)
	if mods.Status != probe.StatusOK || len(mods.Items) != 2 {
		t.Fatalf("modules inesperado: %+v", mods)
	}
	// /proc/modules ausente -> skipped
	emptyRoot := t.TempDir()
	eme := probe.Modules(newCtx(t, emptyRoot))
	if eme.Status != probe.StatusSkipped || len(eme.Items) != 0 {
		t.Fatalf("modules ausente debía skipped: %+v", eme)
	}
}

func TestSystemdUnitsProbeAndDiff(t *testing.T) {
	root := testutil.TempRoot(t, "hellfish")
	c := newCtx(t, root)
	res := probe.SystemdUnits(c)
	if res.Status != probe.StatusOK {
		t.Fatalf("status=%s warns=%v", res.Status, res.Warnings)
	}
	hasFile, hasDropin, hasSymlink := false, false, false
	for _, it := range res.Items {
		if it.Key == "unit:etc/systemd/system/foo.service" && it.Meta["kind"] == "file" {
			hasFile = true
		}
		if it.Key == "unit:etc/systemd/system/foo.service.d/override.conf" {
			hasDropin = true
		}
		if strings.Contains(it.Key, "multi-user.target.wants/foo.service") && it.Meta["kind"] == "symlink" {
			hasSymlink = true
			if it.Meta["target"] != "/etc/systemd/system/foo.service" {
				t.Fatalf("target symlink=%q", it.Meta["target"])
			}
		}
	}
	if !hasFile || !hasDropin || !hasSymlink {
		t.Fatalf("faltan items systemd: file=%v dropin=%v symlink=%v", hasFile, hasDropin, hasSymlink)
	}
	// cambio de target del symlink -> modified
	link := filepath.Join(root, "etc/systemd/system/multi-user.target.wants/foo.service")
	_ = os.Remove(link)
	_ = os.Symlink("/etc/systemd/system/bar.service", link)
	res2 := probe.SystemdUnits(c)
	base := &model.Baseline{SchemaVersion: 1, Items: res.Items}
	findings, _ := baseline.Diff(base, []probe.CheckResult{res2}, time.Now())
	found := false
	for _, f := range findings {
		if strings.Contains(f.Subject, "multi-user.target.wants/foo.service") && f.Evidence["change"] == "modified" && f.Severity == "high" {
			found = true
		}
	}
	if !found {
		t.Fatalf("symlink cambiado debía ser modified high: %+v", findings)
	}
	// distro no debian -> skipped
	c2 := newCtx(t, testutil.TempRoot(t, "endymion"))
	if r := probe.SystemdUnits(c2); r.Status != probe.StatusSkipped || r.Note != "not_debian" {
		t.Fatalf("endymion systemd debía skipped not_debian: %+v", r)
	}
}

func TestLoginsProbe(t *testing.T) {
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	lastOut := strings.Join([]string{
		"ldgnu    tty1         Wed Dec 30 09:00:00 2026   still logged in",
		"ldgnu    pts/0        203.0.113.5 Wed Dec 30 10:00:00 2026   gone - no logout",
		"alice    pts/1        10.0.0.9     Mon Dec 29 08:00 2026 - down",
		"reboot   system boot  Wed Dec 30 08:00:00 2026   still running",
		"wtmp begins Wed Dec 30 08:00:00 2026",
	}, "\n")
	var failLines []string
	for i := 0; i < 20; i++ {
		failLines = append(failLines, "root     ssh:notty    198.51.100.7     Wed Dec 30 11:00:00 2026")
	}
	failLines = append(failLines, "btmp begins Wed Dec 30 00:00:00 2026")
	runner := &testutil.FakeRunner{Handler: func(ctx context.Context, name string, args []string) (guard.Result, error) {
		switch name {
		case "last":
			return guard.Result{Stdout: []byte(lastOut)}, nil
		case "lastb":
			return guard.Result{Stdout: []byte(strings.Join(failLines, "\n"))}, nil
		}
		return guard.Result{}, nil
	}}
	c := &probe.Ctx{Context: context.Background(), FS: env.NewRootFS(t.TempDir()), Home: "/home/ldgnu", Clock: testutil.NewFakeClock(now), Runner: runner}
	res := probe.Logins(c)
	if res.Status != probe.StatusOK {
		t.Fatalf("status=%s", res.Status)
	}
	if len(res.Direct) != 1 || res.Direct[0].Severity != "high" {
		t.Fatalf("esperaba finding directo por >=20 fallidos: %+v", res.Direct)
	}
	items := map[string]model.Item{}
	for _, it := range res.Items {
		items[it.Key] = it
	}
	if items["login:ldgnu@@tty1"].Meta["remote"] != "false" {
		t.Fatalf("login local inesperado: %+v", items)
	}
	if items["login:ldgnu@203.0.113.5@pts/0"].Meta["remote"] != "true" {
		t.Fatalf("login remoto inesperado: %+v", items)
	}
	if _, ok := items["fail:root@198.51.100.7"]; !ok {
		t.Fatalf("falta item fail: %+v", items)
	}
	// novelty: remoto medium, local info
	base := &model.Baseline{SchemaVersion: 1, Items: []model.Item{}}
	findings, _ := baseline.Diff(base, []probe.CheckResult{res}, now)
	sevBySubj := map[string]string{}
	for _, f := range findings {
		sevBySubj[f.Subject] = f.Severity
	}
	if sevBySubj["login:ldgnu@203.0.113.5@pts/0"] != "medium" {
		t.Fatalf("login remoto nuevo debía medium: %v", sevBySubj)
	}
	if sevBySubj["login:ldgnu@@tty1"] != "info" {
		t.Fatalf("login local nuevo debía info: %v", sevBySubj)
	}
	// lastb sin permisos -> coverage permission_denied sin romper
	runner2 := &testutil.FakeRunner{Handler: func(ctx context.Context, name string, args []string) (guard.Result, error) {
		if name == "lastb" {
			return guard.Result{Stderr: []byte("lastb: Could not open /var/log/btmp: Permission denied"), ExitCode: 1}, nil
		}
		return guard.Result{Stdout: []byte(lastOut)}, nil
	}}
	c.Runner = runner2
	res2 := probe.Logins(c)
	if res2.Status != probe.StatusOK || len(res2.Skipped) == 0 || res2.Skipped[0].Reason != probe.StatusPermissionDenied {
		t.Fatalf("lastb denegado debía coverage: %+v", res2)
	}
}

func TestEqueryProbeParsingChunkingAndTimeout(t *testing.T) {
	root := testutil.TempRoot(t, "endymion")
	c := newCtx(t, root)
	var checkCalls [][]string
	var listCalls [][]string
	runner := &testutil.FakeRunner{Handler: func(ctx context.Context, name string, args []string) (guard.Result, error) {
		if len(args) > 0 && args[0] == "list" {
			listCalls = append(listCalls, append([]string{}, args...))
			// Reproducir gentoolkit 0.3+: sin '*' falla con exit 2.
			hasStar := false
			for _, a := range args {
				if a == "*" {
					hasStar = true
				}
			}
			if !hasStar {
				return guard.Result{Stderr: []byte("Use '*' to check all installed packages\n"), ExitCode: 2}, nil
			}
			return guard.Result{Stdout: []byte("app-misc/a\napp-misc/b\n")}, nil
		}
		checkCalls = append(checkCalls, append([]string{}, args...))
		out := " * Checking ...\n\x1b[31m!!! /usr/bin/foo has incorrect mtime\x1b[0m\n!!! /usr/bin/foo has incorrect MD5 checksum\n!!! /usr/bin/bar has incorrect mtime\n * Checking done\n"
		errOut := "!!! /usr/bin/baz has incorrect MD5sum\n!!! /usr/bin/qux has wrong mtime (is 1, should be 2)\n"
		return guard.Result{Stdout: []byte(out), Stderr: []byte(errOut)}, nil
	}}
	c.Runner = runner
	res := probe.Equery(c)
	if res.Status != probe.StatusOK || len(res.Items) != 4 {
		t.Fatalf("items=%+v status=%s", res.Items, res.Status)
	}
	byKey := map[string]string{}
	for _, it := range res.Items {
		byKey[it.Key] = it.Meta["reason"]
	}
	if byKey["eq:/usr/bin/foo"] != "checksum" || byKey["eq:/usr/bin/bar"] != "mtime" ||
		byKey["eq:/usr/bin/baz"] != "checksum" || byKey["eq:/usr/bin/qux"] != "mtime" {
		t.Fatalf("parseo equery inesperado: %v", byKey)
	}
	if len(checkCalls) != 1 {
		t.Fatalf("llamadas check=%d", len(checkCalls))
	}
	for _, a := range checkCalls[0] {
		if a == "-q" {
			t.Fatalf("equery check no debe usar -q (gentoolkit actual da exit 2): %v", checkCalls[0])
		}
	}
	if len(listCalls) != 1 {
		t.Fatalf("llamadas list=%d", len(listCalls))
	}
	if got := listCalls[0][len(listCalls[0])-1]; got != "*" {
		t.Fatalf("equery list debe pasar '*' final (gentoolkit 0.3+), args=%v", listCalls[0])
	}
	// chunking > 150 specs
	var list strings.Builder
	for i := 0; i < 320; i++ {
		fmt.Fprintf(&list, "cat/pkg%d\n", i)
	}
	calls := 0
	runner2 := &testutil.FakeRunner{Handler: func(ctx context.Context, name string, args []string) (guard.Result, error) {
		if args[0] == "list" {
			return guard.Result{Stdout: []byte(list.String())}, nil
		}
		calls++
		return guard.Result{Stdout: []byte("")}, nil
	}}
	c.Runner = runner2
	res2 := probe.Equery(c)
	if res2.Status != probe.StatusOK || calls != 3 {
		t.Fatalf("chunking: status=%s calls=%d", res2.Status, calls)
	}
	// timeout en check
	ctx3, cancel3 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel3()
	c.Context = ctx3
	runner3 := &testutil.FakeRunner{Handler: func(ctx context.Context, name string, args []string) (guard.Result, error) {
		if args[0] == "list" {
			return guard.Result{Stdout: []byte("app-misc/a\n")}, nil
		}
		<-ctx.Done()
		return guard.Result{TimedOut: true}, ctx.Err()
	}}
	c.Runner = runner3
	c.EqueryTimeout = 50 * time.Millisecond
	res3 := probe.Equery(c)
	if res3.Status != probe.StatusTimeout {
		t.Fatalf("esperaba timeout, fue %+v", res3)
	}
	// emerge activo -> skipped warning
	c.EqueryTimeout = time.Second
	c.EmergeActive = true
	res4 := probe.Equery(c)
	if res4.Status != probe.StatusSkipped || len(res4.Warnings) == 0 {
		t.Fatalf("emerge activo debía skipped: %+v", res4)
	}
	// equery ausente
	runner4 := &testutil.FakeRunner{Missing: map[string]bool{"equery": true}}
	c.EmergeActive = false
	c.Runner = runner4
	res5 := probe.Equery(c)
	if res5.Status != probe.StatusSkipped {
		t.Fatalf("equery ausente debía skipped: %+v", res5)
	}
}
