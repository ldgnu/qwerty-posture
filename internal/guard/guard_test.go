package guard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckDiskWith(t *testing.T) {
	need := uint64(1024 * 1024 * 1024)
	err := CheckDiskWith("/tmp", need, func(string) (uint64, error) { return 512 * 1024 * 1024, nil })
	if err == nil || !strings.Contains(err.Error(), "necesito 1024 MiB") {
		t.Fatalf("esperaba error claro de disco, fue %v", err)
	}
	if err := CheckDiskWith("/tmp", need, func(string) (uint64, error) { return need, nil }); err != nil {
		t.Fatalf("disco suficiente no debería fallar: %v", err)
	}
	if err := CheckDiskWith("/tmp", need, func(string) (uint64, error) { return 0, errors.New("boom") }); err == nil {
		t.Fatal("esperaba error de statfs")
	}
}

func TestCheckRAM(t *testing.T) {
	dir := t.TempDir()
	mem := filepath.Join(dir, "meminfo")
	if err := os.WriteFile(mem, []byte("MemTotal: 1000 kB\nMemAvailable: 256000 kB\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckRAM(mem, 512*1024*1024); err == nil || !strings.Contains(err.Error(), "512 MiB") {
		t.Fatalf("esperaba error de RAM, fue %v", err)
	}
	if err := CheckRAM(mem, 100*1024*1024); err != nil {
		t.Fatalf("RAM suficiente no debería fallar: %v", err)
	}
}

func TestEmergeActiveDetection(t *testing.T) {
	dir := t.TempDir()
	proc := filepath.Join(dir, "proc")
	lock := filepath.Join(dir, "portage.lock")
	if active, _ := EmergeActive(proc, lock); active {
		t.Fatal("no debería detectar emerge")
	}
	if err := os.MkdirAll(filepath.Join(proc, "1234"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proc, "1234", "comm"), []byte("emerge\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	active, reasons := EmergeActive(proc, lock)
	if !active || len(reasons) == 0 {
		t.Fatalf("debía detectar emerge: active=%v reasons=%v", active, reasons)
	}
	// ebuild y lock
	proc2 := filepath.Join(dir, "proc2")
	if err := os.MkdirAll(filepath.Join(proc2, "55"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(proc2, "55", "comm"), []byte("ebuild"), 0o644)
	if active, _ := EmergeActive(proc2, lock); !active {
		t.Fatal("debía detectar ebuild")
	}
	_ = os.RemoveAll(proc2)
	_ = os.WriteFile(lock, []byte("x"), 0o600)
	if active, _ := EmergeActive(proc2, lock); !active {
		t.Fatal("debía detectar lock de portage")
	}
}

func TestProcRunnerAllowlistAndLCAll(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "last")
	body := "#!/bin/sh\necho \"$LC_ALL\"\nexit 3\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	oldPath := os.Getenv("PATH")
	t.Setenv("PATH", dir)
	defer os.Setenv("PATH", oldPath)
	r := &ProcRunner{UseIonice: false}
	res, err := r.Run(context.Background(), "last", "-n", "1")
	if err != nil {
		t.Fatalf("run error: %v", err)
	}
	if strings.TrimSpace(string(res.Stdout)) != "C" {
		t.Fatalf("LC_ALL no fue C: %q", res.Stdout)
	}
	if res.ExitCode != 3 {
		t.Fatalf("exit code=%d want 3", res.ExitCode)
	}
	if _, err := r.Run(context.Background(), "emerge", "--sync"); err == nil {
		t.Fatal("emerge debe estar prohibido por allowlist")
	}
	if _, err := r.Run(context.Background(), "sh", "-c", "echo x"); err == nil {
		t.Fatal("sh debe estar prohibido por allowlist")
	}
}

func TestProcRunnerTimeoutKillsProcess(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "last")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nsleep 10\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldPath := os.Getenv("PATH")
	t.Setenv("PATH", dir+":"+oldPath)
	r := &ProcRunner{UseIonice: false}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	res, err := r.Run(ctx, "last")
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("esperaba DeadlineExceeded, fue %v", err)
	}
	if !res.TimedOut {
		t.Fatal("TimedOut debería ser true")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("timeout tardó demasiado: %s", time.Since(start))
	}
}

func TestMergeConfig(t *testing.T) {
	base := DefaultConfig()
	d1 := 10 * time.Second
	d2 := 500 * time.Second
	cfg := Merge(base, &d1, &d2, true)
	if cfg.Phase1Timeout != d1 || cfg.Phase2Timeout != d1 {
		t.Fatalf("phase timeout no aplicado: %+v", cfg)
	}
	if cfg.EqueryTimeout != MaxEqueryTimeout {
		t.Fatalf("equery timeout debía clampearse a %s, fue %s", MaxEqueryTimeout, cfg.EqueryTimeout)
	}
	if !cfg.NoNice {
		t.Fatal("NoNice debería ser true")
	}
}
