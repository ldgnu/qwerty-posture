package baseline

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/ldgnu/qwerty-posture/internal/model"
)

var (
	ErrNotFound     = errors.New("baseline no encontrado")
	ErrIncompatible = errors.New("baseline con schema_version incompatible")
)

func SortItems(items []model.Item) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Check != items[j].Check {
			return items[i].Check < items[j].Check
		}
		return items[i].Key < items[j].Key
	})
}

func Load(path string) (*model.Baseline, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var b model.Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("baseline inválido: %w", err)
	}
	if b.SchemaVersion != model.SchemaVersion {
		return nil, fmt.Errorf("%w: %d", ErrIncompatible, b.SchemaVersion)
	}
	if b.Items == nil {
		b.Items = []model.Item{}
	}
	for i := range b.Items {
		if b.Items[i].Meta == nil {
			b.Items[i].Meta = map[string]string{}
		}
		b.Items[i].Lines = nil
	}
	return &b, nil
}

func Save(path string, b *model.Baseline) error {
	if b.SchemaVersion == 0 {
		b.SchemaVersion = model.SchemaVersion
	}
	if b.Items == nil {
		b.Items = []model.Item{}
	}
	SortItems(b.Items)
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return WriteAtomic(path, data, 0o600)
}

// WriteAtomic escribe temp en el mismo dir + fsync + rename atómico.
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

// CopyFileAtomic copia src a dst de forma atómica conservando permisos básicos.
func CopyFileAtomic(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return WriteAtomic(dst, data, 0o600)
}
