package testutil

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/env"
	"github.com/ldgnu/qwerty-posture/internal/guard"
)

// RepoRoot devuelve la raíz del repo (donde está go.mod).
func RepoRoot() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "."
	}
	dir := filepath.Dir(file)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "."
		}
		dir = parent
	}
}

// TempRoot copia testdata/fixtures/<fixture> a un tempdir y devuelve el root.
func TempRoot(t *testing.T, fixture string) string {
	t.Helper()
	src := filepath.Join(RepoRoot(), "testdata", "fixtures", fixture)
	dst := filepath.Join(t.TempDir(), "root")
	if err := CopyTree(src, dst); err != nil {
		t.Fatalf("copiando fixture %s: %v", fixture, err)
	}
	return dst
}

// CopyTree copia archivos, dirs, symlinks y modos.
func CopyTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			link, err := os.Readlink(path)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			return os.Symlink(link, target)
		case d.IsDir():
			if err := os.MkdirAll(target, info.Mode().Perm()); err != nil {
				return err
			}
			return os.Chmod(target, info.Mode().Perm())
		default:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			in, err := os.Open(path)
			if err != nil {
				return err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
			if err != nil {
				_ = in.Close()
				return err
			}
			_, cpErr := io.Copy(out, in)
			_ = in.Close()
			clErr := out.Close()
			if cpErr != nil {
				return cpErr
			}
			if clErr != nil {
				return clErr
			}
			return os.Chmod(target, info.Mode().Perm())
		}
	})
}

type Call struct {
	Name string
	Args []string
}

type FakeRunner struct {
	Handler   func(ctx context.Context, name string, args []string) (guard.Result, error)
	Calls     []Call
	LookPaths map[string]string
	Missing   map[string]bool
}

func (r *FakeRunner) Run(ctx context.Context, name string, args ...string) (guard.Result, error) {
	cp := append([]string{}, args...)
	r.Calls = append(r.Calls, Call{Name: name, Args: cp})
	if r.Handler == nil {
		return guard.Result{ExitCode: 0}, nil
	}
	return r.Handler(ctx, name, cp)
}

func (r *FakeRunner) LookPath(name string) (string, error) {
	if r.Missing != nil && r.Missing[name] {
		return "", errors.New("not found")
	}
	if r.LookPaths != nil {
		if p, ok := r.LookPaths[name]; ok {
			if p == "" {
				return "", errors.New("not found")
			}
			return p, nil
		}
	}
	return "/fakebin/" + name, nil
}

func (r *FakeRunner) CallsOf(name string) []Call {
	var out []Call
	for _, c := range r.Calls {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

type FakeClock struct {
	T time.Time
}

func NewFakeClock(t time.Time) *FakeClock { return &FakeClock{T: t} }

func (c *FakeClock) Now() time.Time { return c.T }
func (c *FakeClock) Advance(d time.Duration) { c.T = c.T.Add(d) }

// FakeFS envuelve un RootFS y puede simular errores por path lógico.
type FakeFS struct {
	Base   *env.RootFS
	Errors map[string]error
}

func NewFakeFS(root string) *FakeFS {
	return &FakeFS{Base: env.NewRootFS(root), Errors: map[string]error{}}
}

func (f *FakeFS) errFor(path string) error {
	if f.Errors != nil {
		if err, ok := f.Errors[path]; ok {
			return err
		}
	}
	return nil
}

func (f *FakeFS) ReadFile(path string) ([]byte, error) {
	if err := f.errFor(path); err != nil {
		return nil, err
	}
	return f.Base.ReadFile(path)
}

func (f *FakeFS) ReadDir(path string) ([]os.DirEntry, error) {
	if err := f.errFor(path); err != nil {
		return nil, err
	}
	return f.Base.ReadDir(path)
}

func (f *FakeFS) Stat(path string) (os.FileInfo, error) {
	if err := f.errFor(path); err != nil {
		return nil, err
	}
	return f.Base.Stat(path)
}

func (f *FakeFS) Lstat(path string) (os.FileInfo, error) {
	if err := f.errFor(path); err != nil {
		return nil, err
	}
	return f.Base.Lstat(path)
}

func (f *FakeFS) Readlink(path string) (string, error) {
	if err := f.errFor(path); err != nil {
		return "", err
	}
	return f.Base.Readlink(path)
}

func (f *FakeFS) Glob(pattern string) ([]string, error) {
	if err := f.errFor(pattern); err != nil {
		return nil, err
	}
	return f.Base.Glob(pattern)
}

func LoadGolden(t *testing.T, rel string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(RepoRoot(), "testdata", "golden", rel))
	if err != nil {
		t.Fatalf("leyendo golden %s: %v", rel, err)
	}
	return data
}
