package env

import (
	"os"
	"path/filepath"
	"strings"
)

// FS abstrae lecturas del sistema (o de un root alternativo/fixture).
type FS interface {
	ReadFile(path string) ([]byte, error)
	ReadDir(path string) ([]os.DirEntry, error)
	Stat(path string) (os.FileInfo, error)
	Lstat(path string) (os.FileInfo, error)
	Readlink(path string) (string, error)
	Glob(pattern string) ([]string, error)
}

// RootFS implementa FS resolviendo paths lógicos "/etc/passwd" contra Root.
type RootFS struct {
	Root string
}

func NewRootFS(root string) *RootFS {
	if root == "" {
		root = "/"
	}
	return &RootFS{Root: filepath.Clean(root)}
}

// Join resuelve un path lógico dentro del root sin permitir escapes por "..".
func (r *RootFS) Join(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	clean := filepath.Clean(p)
	if r.Root == "/" || r.Root == "" {
		return clean
	}
	rel := strings.TrimPrefix(clean, "/")
	return filepath.Join(r.Root, rel)
}

// Logical convierte un path real dentro del root a su path lógico.
func (r *RootFS) Logical(real string) string {
	if r.Root == "/" || r.Root == "" {
		return filepath.Clean(real)
	}
	rel, err := filepath.Rel(r.Root, real)
	if err != nil || strings.HasPrefix(rel, "..") {
		return filepath.Clean(real)
	}
	return "/" + filepath.ToSlash(rel)
}

func (r *RootFS) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(r.Join(path))
}

func (r *RootFS) ReadDir(path string) ([]os.DirEntry, error) {
	return os.ReadDir(r.Join(path))
}

func (r *RootFS) Stat(path string) (os.FileInfo, error) {
	return os.Stat(r.Join(path))
}

func (r *RootFS) Lstat(path string) (os.FileInfo, error) {
	return os.Lstat(r.Join(path))
}

func (r *RootFS) Readlink(path string) (string, error) {
	return os.Readlink(r.Join(path))
}

func (r *RootFS) Glob(pattern string) ([]string, error) {
	realPattern := r.Join(pattern)
	matches, err := filepath.Glob(realPattern)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, r.Logical(m))
	}
	return out, nil
}
