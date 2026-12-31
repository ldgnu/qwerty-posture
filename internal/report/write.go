package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/model"
)

const maxHistory = 30

func WriteAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// Paths calcula las rutas de salida dentro de dataDir.
func Paths(dataDir, hostname string) model.ReportFiles {
	return model.ReportFiles{
		JSON:     filepath.Join(dataDir, "latest.json"),
		Markdown: filepath.Join(dataDir, "latest.md"),
		Waybar:   filepath.Join(dataDir, "waybar.json"),
	}
}

// Write escribe latest.json/latest.md/waybar.json y el historial atómicamente.
func Write(rep *model.Report, dataDir, hostname string, now time.Time) (model.ReportFiles, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return model.ReportFiles{}, err
	}
	_ = os.Chmod(dataDir, 0o700)
	files := Paths(dataDir, hostname)
	rep.Files = files
	rep.Waybar = BuildWaybar(*rep)

	jsonData, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return files, err
	}
	jsonData = append(jsonData, '\n')
	mdData := []byte(RenderMarkdown(*rep))
	waybarData, err := json.Marshal(rep.Waybar)
	if err != nil {
		return files, err
	}
	waybarData = append(waybarData, '\n')

	reportsDir := filepath.Join(dataDir, "reports", hostname)
	if err := os.MkdirAll(reportsDir, 0o700); err != nil {
		return files, err
	}
	histPath := filepath.Join(reportsDir, now.Format("20060102-150405")+".json")
	if err := WriteAtomic(histPath, jsonData, 0o600); err != nil {
		return files, err
	}
	if err := WriteAtomic(files.JSON, jsonData, 0o600); err != nil {
		return files, err
	}
	if err := WriteAtomic(files.Markdown, mdData, 0o600); err != nil {
		return files, err
	}
	if err := WriteAtomic(files.Waybar, waybarData, 0o644); err != nil {
		return files, err
	}
	pruneReports(reportsDir, maxHistory)
	return files, nil
}

func pruneReports(dir string, keep int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		names = append(names, e.Name())
	}
	if len(names) <= keep {
		return
	}
	sort.Strings(names)
	for _, n := range names[:len(names)-keep] {
		_ = os.Remove(filepath.Join(dir, n))
	}
}

// TryLock intenta tomar flock exclusivo no bloqueante sobre dataDir/lock.
// Devuelve (release, true, nil) si lo tomó; (nil, false, nil) si está ocupado.
func TryLock(path string) (func(), bool, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, err
	}
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, false, nil
		}
		return nil, false, err
	}
	release := func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}
	return release, true, nil
}

var _ = fmt.Sprintf
