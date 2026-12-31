package env_test

import (
	"errors"
	"io/fs"
	"os"
	"testing"

	"github.com/ldgnu/qwerty-posture/internal/env"
	"github.com/ldgnu/qwerty-posture/internal/testutil"
)

func TestRootFSContainmentSymlinks(t *testing.T) {
	root := testutil.TempRoot(t, "symlink-escape")
	rf := env.NewRootFS(root)

	// symlink relativo dentro del root: permitido
	data, err := rf.ReadFile("/etc/safe-link")
	if err != nil || string(data) != "ok\n" {
		t.Fatalf("symlink interno debe leerse: data=%q err=%v", data, err)
	}
	if st, err := rf.Stat("/etc/safe-link"); err != nil || st.IsDir() {
		t.Fatalf("stat symlink interno: st=%v err=%v", st, err)
	}
	if entries, err := rf.ReadDir("/etc"); err != nil || len(entries) == 0 {
		t.Fatalf("readdir /etc: %v %v", entries, err)
	}

	// symlink absoluto que apunta fuera del root: no debe leer el host
	if data, err := rf.ReadFile("/etc/escape"); err == nil || len(data) != 0 {
		t.Fatalf("ReadFile debió fallar sin leer /etc/passwd del host: data=%q err=%v", data, err)
	} else if !errors.Is(err, fs.ErrPermission) || !os.IsPermission(err) {
		t.Fatalf("error esperado tipo permission, fue %v", err)
	}
	if _, err := rf.Stat("/etc/escape"); err == nil || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("Stat escape debía ser permission, fue %v", err)
	}
	if _, err := rf.ReadDir("/etc/escape-dir"); err == nil || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("ReadDir escape debía ser permission, fue %v", err)
	}
	// symlink intermedio que escapa (dir -> /etc, luego passwd)
	if _, err := rf.ReadFile("/etc/escape-dir/passwd"); err == nil || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("ReadFile via symlink intermedio debía ser permission, fue %v", err)
	}
	if _, err := rf.Lstat("/etc/escape-dir/passwd"); err == nil || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("Lstat via symlink intermedio debía ser permission, fue %v", err)
	}
	// el symlink en sí se puede listar/leer target sin seguirlo
	lst, err := rf.Lstat("/etc/escape")
	if err != nil || lst.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("Lstat del symlink: %v %v", lst, err)
	}
	if target, err := rf.Readlink("/etc/escape"); err != nil || target != "/etc/passwd" {
		t.Fatalf("Readlink=%q err=%v", target, err)
	}
	// glob bajo directorio que escapa se rechaza antes de listar el host
	if matches, err := rf.Glob("/etc/escape-dir/*"); err == nil || !errors.Is(err, fs.ErrPermission) || len(matches) != 0 {
		t.Fatalf("Glob escape debía permission sin matches: %v %v", matches, err)
	}
}
