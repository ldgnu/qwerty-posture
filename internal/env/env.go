package env

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Clock interface {
	Now() time.Time
}

type RealClock struct{}

func (RealClock) Now() time.Time { return time.Now() }

// Options son los overrides de CLI para construir el entorno.
type Options struct {
	Root     string
	DataDir  string
	CacheDir string
	Home     string
	Clock    Clock
}

// Env concentra paths, identidad del host y reloj. Único lugar que conoce paths absolutos.
type Env struct {
	Root       string
	FS         *RootFS
	Home       string
	DataDir    string
	CacheDir   string
	Hostname   string
	Distro     OSRelease
	Kernel     string
	Graphical  bool
	Privileged bool
	Clock      Clock
}

func New(opts Options) (*Env, error) {
	root := opts.Root
	if root == "" {
		root = "/"
	}
	root = filepath.Clean(root)
	clk := opts.Clock
	if clk == nil {
		clk = RealClock{}
	}
	fs := NewRootFS(root)
	host, _ := os.Hostname()
	if host == "" {
		host = "unknown"
	}
	home := opts.Home
	if home == "" {
		home = resolveHome(root, fs)
	}
	e := &Env{
		Root:     root,
		FS:       fs,
		Home:     filepath.ToSlash(filepath.Clean(home)),
		Hostname: host,
		Clock:    clk,
	}
	if data, err := fs.ReadFile("/etc/os-release"); err == nil {
		e.Distro = ParseOSRelease(data)
	} else {
		e.Distro = OSRelease{Raw: map[string]string{}}
	}
	if data, err := fs.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		e.Kernel = strings.TrimSpace(string(data))
	}
	e.Graphical = os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" || os.Getenv("WAYLAND_SOCKET") != ""
	e.Privileged = os.Geteuid() == 0
	e.DataDir = resolveDataDir(opts.DataDir)
	e.CacheDir = resolveCacheDir(opts.CacheDir)
	return e, nil
}

func resolveHome(root string, fs *RootFS) string {
	if v := os.Getenv("QWERTY_POSTURE_HOME"); v != "" {
		return v
	}
	home := os.Getenv("HOME")
	if root == "/" {
		if home == "" {
			home = "/root"
		}
		return home
	}
	if home != "" {
		if _, err := fs.Stat(home); err == nil {
			return home
		}
	}
	// Fallback para fixtures: primer directorio bajo <root>/home.
	if entries, err := fs.ReadDir("/home"); err == nil {
		for _, ent := range entries {
			if ent.IsDir() {
				return "/home/" + ent.Name()
			}
		}
	}
	return "/home/user"
}

func resolveDataDir(override string) string {
	if override != "" {
		return override
	}
	if v := os.Getenv("XDG_DATA_HOME"); v != "" {
		return filepath.Join(v, "qwerty-posture")
	}
	home := os.Getenv("HOME")
	if home == "" {
		home = "/tmp"
	}
	return filepath.Join(home, ".local", "share", "qwerty-posture")
}

func resolveCacheDir(override string) string {
	if override != "" {
		return override
	}
	if v := os.Getenv("XDG_CACHE_HOME"); v != "" {
		return filepath.Join(v, "qwerty-posture")
	}
	home := os.Getenv("HOME")
	if home == "" {
		home = "/tmp"
	}
	return filepath.Join(home, ".cache", "qwerty-posture")
}

func (e *Env) DistroFamily() string {
	return e.Distro.Distro().Family()
}

func (e *Env) DistroID() string {
	d := e.Distro.Distro()
	if d == DistroUnknown {
		return strings.ToLower(e.Distro.ID)
	}
	return string(d)
}
