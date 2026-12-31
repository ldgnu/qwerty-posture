package probe

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/ldgnu/qwerty-posture/internal/env"
	"github.com/ldgnu/qwerty-posture/internal/model"
)

const maxConfigFileBytes = 8 * 1024 * 1024

func isPermission(err error) bool { return errors.Is(err, fs.ErrPermission) }
func isNotExist(err error) bool   { return errors.Is(err, fs.ErrNotExist) }

// NormalizeLines separa por \n, quita \r final y descarta blank/comentarios opcionalmente.
func NormalizeLines(data []byte, ignoreComments bool) (lines []string, lineHashes []string) {
	raw := bytes.Split(data, []byte{'\n'})
	for _, b := range raw {
		b = bytes.TrimSuffix(b, []byte{'\r'})
		s := string(b)
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		if ignoreComments && strings.HasPrefix(trimmed, "#") {
			continue
		}
		lines = append(lines, s)
		lineHashes = append(lineHashes, model.HashString(s))
	}
	return lines, lineHashes
}

func hashLineHashes(lineHashes []string) string {
	return model.HashString(strings.Join(lineHashes, "\n"))
}

// ProbeTextFile arma un Item de archivo de texto con line_hashes y meta.mode.
// status "" = ok; "absent"; "permission_denied"; "error".
func ProbeTextFile(fsys env.FS, logicalPath, checkID string, ignoreComments bool) (model.Item, string, error) {
	lst, err := fsys.Lstat(logicalPath)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return model.Item{}, StatusPermissionDenied, err
		}
		if errors.Is(err, fs.ErrNotExist) {
			return model.Item{}, "absent", nil
		}
		return model.Item{}, StatusError, err
	}
	_ = lst
	linkTarget := ""
	if lst.Mode()&os.ModeSymlink != 0 {
		t, err := fsys.Readlink(logicalPath)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				return model.Item{}, StatusPermissionDenied, err
			}
			return model.Item{}, StatusError, err
		}
		linkTarget = t
	}
	st, err := fsys.Stat(logicalPath)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return model.Item{}, StatusPermissionDenied, err
		}
		if errors.Is(err, fs.ErrNotExist) {
			return model.Item{}, "absent", nil
		}
		return model.Item{}, StatusError, err
	}
	if st.IsDir() {
		return model.Item{}, "absent", nil
	}
	if st.Size() > maxConfigFileBytes {
		return model.Item{}, StatusError, fmt.Errorf("archivo demasiado grande (%d bytes): %s", st.Size(), logicalPath)
	}
	data, err := fsys.ReadFile(logicalPath)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return model.Item{}, StatusPermissionDenied, err
		}
		if errors.Is(err, fs.ErrNotExist) {
			return model.Item{}, "absent", nil
		}
		return model.Item{}, StatusError, err
	}
	lines, lh := NormalizeLines(data, ignoreComments)
	meta := map[string]string{
		"mode": fmt.Sprintf("%04o", st.Mode().Perm()),
		"size": strconv.Itoa(len(data)),
	}
	if linkTarget != "" {
		meta["link_target"] = linkTarget
	}
	item := model.Item{
		Check:      checkID,
		Key:        logicalPath,
		Hash:       hashLineHashes(lh),
		LineHashes: lh,
		Meta:       meta,
		Lines:      lines,
	}
	return item, StatusOK, nil
}

// ReadDirLogical lista nombres de archivos/dirs dentro de un path lógico.
func ReadDirLogical(fsys env.FS, dir string) ([]string, string, error) {
	entries, err := fsys.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return nil, StatusPermissionDenied, err
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil, "absent", nil
		}
		return nil, StatusError, err
	}
	var out []string
	for _, ent := range entries {
		out = append(out, path.Join(dir, ent.Name()))
	}
	sort.Strings(out)
	return out, StatusOK, nil
}

func globLogical(fsys env.FS, pattern string) ([]string, string, error) {
	matches, err := fsys.Glob(pattern)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return nil, StatusPermissionDenied, err
		}
		return nil, StatusError, err
	}
	sort.Strings(matches)
	return matches, StatusOK, nil
}

// FileCollector acumula items y cobertura mientras recorre paths.
type FileCollector struct {
	res      CheckResult
	items    []model.Item
	seenPath map[string]bool
}

func newFileCollector(check string) *FileCollector {
	return &FileCollector{res: NewResult(check), seenPath: map[string]bool{}}
}

// addFile lee un archivo y lo agrega como item si existe.
func (c *FileCollector) addFile(fsys env.FS, logicalPath string, ignoreComments bool) {
	if c.seenPath[logicalPath] {
		return
	}
	c.seenPath[logicalPath] = true
	item, status, err := ProbeTextFile(fsys, logicalPath, c.res.Check, ignoreComments)
	switch status {
	case StatusOK:
		c.res.Items = append(c.res.Items, item)
	case "absent":
		// path opcional ausente: no es finding ni warning
	case StatusPermissionDenied:
		c.res.AddSkipped(StatusPermissionDenied, logicalPath, "")
		c.res.AddWarning(fmt.Sprintf("%s: permiso denegado en %s", c.res.Check, logicalPath))
	default:
		if err != nil {
			c.res.AddWarning(fmt.Sprintf("%s: %v", c.res.Check, err))
		} else {
			c.res.AddWarning(fmt.Sprintf("%s: no pude leer %s", c.res.Check, logicalPath))
		}
	}
}

func (c *FileCollector) addGlob(fsys env.FS, pattern string, ignoreComments bool) {
	matches, status, err := globLogical(fsys, pattern)
	if status == StatusPermissionDenied {
		c.res.AddSkipped(StatusPermissionDenied, pattern, err.Error())
		c.res.AddWarning(fmt.Sprintf("%s: permiso denegado en %s", c.res.Check, pattern))
		return
	}
	if status == StatusError && err != nil {
		c.res.AddWarning(fmt.Sprintf("%s: %v", c.res.Check, err))
		return
	}
	for _, m := range matches {
		c.addFile(fsys, m, ignoreComments)
	}
}

func (c *FileCollector) finish() CheckResult {
	sortItems(c.res.Items)
	return c.res
}

func sortItems(items []model.Item) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Check != items[j].Check {
			return items[i].Check < items[j].Check
		}
		return items[i].Key < items[j].Key
	})
}
