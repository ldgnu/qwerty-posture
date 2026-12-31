package feeds

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	SchemaVersion = 1
	ParserVersion = "1"
	DefaultTTL    = 24 * time.Hour
)

type Meta struct {
	SchemaVersion int    `json:"schema_version"`
	SourceURL     string `json:"source_url"`
	FetchedAt     string `json:"fetched_at"`
	LastCheckedAt string `json:"last_checked_at,omitempty"`
	ETag          string `json:"etag,omitempty"`
	LastModified  string `json:"last_modified,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	Bytes         int64  `json:"bytes"`
	Status        string `json:"status"`
	ParserVersion string `json:"parser_version,omitempty"`
	FeedDate      string `json:"feed_date,omitempty"`
	Count         int    `json:"count,omitempty"`
	ScoreDate     string `json:"score_date,omitempty"`
	ModelVersion  string `json:"model_version,omitempty"`
	Rows          int    `json:"rows,omitempty"`
	Suite         string `json:"suite,omitempty"`
	ExitCode      int    `json:"exit_code,omitempty"`
}

func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func ReadMeta(path string) (*Meta, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Meta
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	if m.SchemaVersion != SchemaVersion {
		return nil, errors.New("schema_version de meta desconocido")
	}
	return &m, nil
}

func WriteMeta(path string, m *Meta) error {
	if m.SchemaVersion == 0 {
		m.SchemaVersion = SchemaVersion
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return WriteAtomic(path, data, 0o600)
}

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

func MetaAge(m *Meta, now time.Time) time.Duration {
	if m == nil || m.FetchedAt == "" {
		return time.Duration(1<<62 - 1)
	}
	t, err := time.Parse(time.RFC3339, m.FetchedAt)
	if err != nil {
		return time.Duration(1<<62 - 1)
	}
	if now.Before(t) {
		return 0
	}
	return now.Sub(t)
}

func IsFresh(m *Meta, now time.Time, ttl time.Duration) bool {
	if m == nil || m.Status != "ok" {
		return false
	}
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	return MetaAge(m, now) < ttl
}

// AcquireLock intenta un flock exclusivo con espera corta.
func AcquireLock(path string, wait time.Duration) (func(), error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			release := func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}
			return release, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			_ = f.Close()
			return nil, err
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("lock ocupado: %s", path)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

type FeedInfo struct {
	Source    string
	AgeHours  float64
	Stale     bool
	FetchedAt string
	FeedDate  string
	ScoreDate string
	Warnings  []string
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}
