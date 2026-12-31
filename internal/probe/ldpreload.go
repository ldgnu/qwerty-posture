package probe

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/model"
)

const checkLDPreload = "files.ld_preload"

func LDPreload(c *Ctx) CheckResult {
	res := NewResult(checkLDPreload)
	path := "/etc/ld.so.preload"
	item, status, err := ProbeTextFile(c.FS, path, checkLDPreload, true)
	switch status {
	case StatusOK:
		res.Items = append(res.Items, item)
		if content := preloadNonEmptyContent(c, path, item); content != "" {
			res.Direct = append(res.Direct, ldPreloadFinding(c, path, item.Hash, content))
		}
	case "absent":
		res.Note = "ausente"
	case StatusPermissionDenied:
		res.AddSkipped(StatusPermissionDenied, path, "")
		res.AddWarning(fmt.Sprintf("%s: permiso denegado en %s", checkLDPreload, path))
	default:
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			res.AddWarning(fmt.Sprintf("%s: %v", checkLDPreload, err))
		}
	}
	return res
}

func preloadNonEmptyContent(c *Ctx, logicalPath string, item model.Item) string {
	// Usa las líneas normalizadas; si el archivo tiene contenido no vacío, devuelve la primera.
	for _, l := range item.Lines {
		if strings.TrimSpace(l) != "" {
			return l
		}
	}
	// Fallback por si Lines no vino cargado (no debería pasar en probe).
	if data, err := c.FS.ReadFile(logicalPath); err == nil {
		for _, l := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(l) != "" {
				return strings.TrimRight(l, "\r")
			}
		}
	}
	return ""
}

func ldPreloadFinding(c *Ctx, path, hash, preview string) model.Finding {
	created := ""
	now := time.Now()
	if c.Clock != nil {
		now = c.Clock.Now()
	}
	created = now.Format(time.RFC3339)
	nonEmpty := 0
	// contamos líneas no vacías en el preview? evidence acotada: alcanza 1
	if strings.TrimSpace(preview) != "" {
		nonEmpty = 1
	}
	return model.Finding{
		ID:             "p1.files.ld_preload.nonempty:" + path,
		Phase:          1,
		Category:       "intrusion",
		Severity:       "high",
		Title:          "ld.so.preload con contenido",
		Subject:        path,
		Detail:         "El archivo /etc/ld.so.preload tiene contenido no vacío; la precarga de bibliotecas es un indicador de riesgo objetivo.",
		Evidence:       map[string]any{"check": checkLDPreload, "change": "nonempty", "nonempty": true, "lines_observed": nonEmpty, "line_preview": model.Preview(preview, 80)},
		Fingerprint:    model.Fingerprint(checkLDPreload, path, "nonempty", hash),
		Recommendation: "Revisar el contenido de /etc/ld.so.preload y las bibliotecas referenciadas; si no es esperado, investigar e investigar el origen.",
		CreatedAt:      created,
	}
}
