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
// Toda operación que sigue symlinks valida que el target resuelto quede
// contenido dentro de Root; si escapa devuelve un error de permiso.
type RootFS struct {
	Root string
}

func NewRootFS(root string) *RootFS {
	if root == "" {
		root = "/"
	}
	root = filepath.Clean(root)
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	return &RootFS{Root: root}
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

func (r *RootFS) absRoot() string {
	if abs, err := filepath.Abs(r.Root); err == nil {
		return abs
	}
	return filepath.Clean(r.Root)
}

func (r *RootFS) resolvedRoot() string {
	root := r.absRoot()
	if res, err := filepath.EvalSymlinks(root); err == nil {
		return res
	}
	return root
}

func pathWithin(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

func escapeError(op, logicalPath string) error {
	return &os.PathError{Op: op, Path: logicalPath, Err: os.ErrPermission}
}

// resolveInside resuelve symlinks del path completo y exige contención en Root.
func (r *RootFS) resolveInside(op, logicalPath string) (string, error) {
	joined := r.Join(logicalPath)
	abs := joined
	if !filepath.IsAbs(abs) {
		a, err := filepath.Abs(abs)
		if err != nil {
			return "", err
		}
		abs = a
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	if !pathWithin(r.resolvedRoot(), resolved) {
		return "", escapeError(op, logicalPath)
	}
	return resolved, nil
}

// resolveParentInside valida sólo el directorio padre (sin seguir el último
// componente), útil para Lstat/Readlink de symlinks que deben poder listarse.
func (r *RootFS) resolveParentInside(op, logicalPath string) (string, error) {
	joined := r.Join(logicalPath)
	abs := joined
	if !filepath.IsAbs(abs) {
		a, err := filepath.Abs(abs)
		if err != nil {
			return "", err
		}
		abs = a
	}
	root := r.absRoot()
	if filepath.Clean(abs) == root {
		return abs, nil
	}
	dir := filepath.Dir(abs)
	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	if !pathWithin(r.resolvedRoot(), resolvedDir) {
		return "", escapeError(op, logicalPath)
	}
	return abs, nil
}

func (r *RootFS) ReadFile(path string) ([]byte, error) {
	resolved, err := r.resolveInside("open", path)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(resolved)
}

func (r *RootFS) ReadDir(path string) ([]os.DirEntry, error) {
	resolved, err := r.resolveInside("readdir", path)
	if err != nil {
		return nil, err
	}
	return os.ReadDir(resolved)
}

func (r *RootFS) Stat(path string) (os.FileInfo, error) {
	resolved, err := r.resolveInside("stat", path)
	if err != nil {
		return nil, err
	}
	return os.Stat(resolved)
}

func (r *RootFS) Lstat(path string) (os.FileInfo, error) {
	abs, err := r.resolveParentInside("lstat", path)
	if err != nil {
		return nil, err
	}
	return os.Lstat(abs)
}

func (r *RootFS) Readlink(path string) (string, error) {
	abs, err := r.resolveParentInside("readlink", path)
	if err != nil {
		return "", err
	}
	return os.Readlink(abs)
}

// globStaticPrefix devuelve el directorio (lógico) anterior al primer comodín.
func globStaticPrefix(pattern string) string {
	parts := strings.Split(filepath.ToSlash(pattern), "/")
	var prefix []string
	for _, p := range parts {
		if strings.ContainsAny(p, "*?[") {
			break
		}
		prefix = append(prefix, p)
	}
	res := strings.Join(prefix, "/")
	if res == "" {
		return "/"
	}
	if !strings.HasPrefix(res, "/") {
		res = "/" + res
	}
	return res
}

func (r *RootFS) Glob(pattern string) ([]string, error) {
	// Antes de expandir, validar que el prefijo estático no escape del root.
	prefix := globStaticPrefix(pattern)
	if prefix != "/" {
		resolved, err := r.resolveInside("glob", prefix)
		if err != nil {
			if os.IsNotExist(err) {
				return []string{}, nil
			}
			return nil, err
		}
		_ = resolved
	}
	realPattern := r.Join(pattern)
	matches, err := filepath.Glob(realPattern)
	if err != nil {
		return nil, err
	}
	root := r.resolvedRoot()
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		abs := m
		if !filepath.IsAbs(abs) {
			if a, err := filepath.Abs(abs); err == nil {
				abs = a
			}
		}
		dir := filepath.Dir(abs)
		resolvedDir, err := filepath.EvalSymlinks(dir)
		if err != nil || !pathWithin(root, resolvedDir) {
			continue
		}
		out = append(out, r.Logical(m))
	}
	return out, nil
}
