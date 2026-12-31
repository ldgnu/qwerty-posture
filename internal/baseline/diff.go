package baseline

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/model"
	"github.com/ldgnu/qwerty-posture/internal/probe"
)

// Diff compara el snapshot actual contra el baseline y devuelve findings de fase 1.
// Los checks cuyo probe no estuvo ok no generan removed (evita falsos positivos).
func Diff(base *model.Baseline, current []probe.CheckResult, now time.Time) ([]model.Finding, []string) {
	findings := []model.Finding{}
	warnings := []string{}
	checkIDs := map[string]bool{}
	for _, r := range current {
		checkIDs[r.Check] = true
	}
	if base != nil {
		for _, it := range base.Items {
			checkIDs[it.Check] = true
		}
	}
	baseByCheck := map[string]map[string]model.Item{}
	if base != nil {
		for _, it := range base.Items {
			if baseByCheck[it.Check] == nil {
				baseByCheck[it.Check] = map[string]model.Item{}
			}
			baseByCheck[it.Check][it.Key] = it
		}
	}
	curResults := map[string]probe.CheckResult{}
	for _, r := range current {
		curResults[r.Check] = r
	}
	for _, r := range current {
		findings = append(findings, r.Direct...)
	}

	// Orden estable de checks.
	ids := make([]string, 0, len(checkIDs))
	for id := range checkIDs {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	for _, check := range ids {
		res, hasRes := curResults[check]
		baseItems := baseByCheck[check]
		if !hasRes {
			if len(baseItems) > 0 {
				warnings = append(warnings, fmt.Sprintf("diff omitido para %s: probe no ejecutado", check))
			}
			continue
		}
		if res.Status != probe.StatusOK {
			if len(baseItems) > 0 || (res.Status != probe.StatusSkipped) {
				warnings = append(warnings, fmt.Sprintf("diff omitido para %s: %s", check, res.Status))
			}
			continue
		}
		if base == nil {
			continue
		}
		curItems := map[string]model.Item{}
		for _, it := range res.Items {
			curItems[it.Key] = it
		}
		keys := map[string]bool{}
		for k := range curItems {
			keys[k] = true
		}
		for k := range baseItems {
			keys[k] = true
		}
		sortedKeys := make([]string, 0, len(keys))
		for k := range keys {
			sortedKeys = append(sortedKeys, k)
		}
		sort.Strings(sortedKeys)
		for _, key := range sortedKeys {
			cur, inCur := curItems[key]
			old, inBase := baseItems[key]
			switch {
			case inCur && !inBase:
				findings = append(findings, buildFinding(check, key, "added", &cur, nil, now))
			case !inCur && inBase:
				findings = append(findings, buildFinding(check, key, "removed", nil, &old, now))
			case inCur && inBase:
				modeChanged := cur.Meta["mode"] != old.Meta["mode"]
				linkChanged := cur.Meta["link_target"] != old.Meta["link_target"]
				targetChanged := cur.Meta["target"] != old.Meta["target"]
				if cur.Hash != old.Hash || modeChanged || linkChanged || targetChanged {
					findings = append(findings, buildFinding(check, key, "modified", &cur, &old, now))
				}
			}
		}
	}
	sortPhase1Findings(findings)
	return findings, warnings
}

func buildFinding(check, key, change string, cur, old *model.Item, now time.Time) model.Finding {
	sev := severityFor(check, key, change, cur, old)
	curHash := ""
	oldHash := ""
	if cur != nil {
		curHash = cur.Hash
	}
	if old != nil {
		oldHash = old.Hash
	}
	subject := key
	title := titleFor(check, key, change)
	detail := detailFor(check, key, change, cur, old)
	evidence := map[string]any{
		"check":  check,
		"change": change,
		"key":    key,
	}
	if cur != nil {
		copyEvidenceMeta(evidence, cur.Meta)
		if len(cur.LineHashes) > 0 && old != nil && change == "modified" {
			added, removed, preview := lineDiff(*old, *cur)
			evidence["added_lines"] = added
			evidence["removed_lines"] = removed
			if preview != "" {
				evidence["line_preview"] = preview
			}
		} else if len(cur.Lines) > 0 && change == "added" && check != "files.authorized_keys" {
			// Preview de la primera línea nueva para archivos de texto;
			// authorized_keys nunca muestra la clave (sólo key_type/key_fp/comment).
			evidence["line_preview"] = model.Preview(cur.Lines[0], 80)
		}
	}
	if old != nil && cur != nil {
		if old.Meta["mode"] != "" && cur.Meta["mode"] != "" && old.Meta["mode"] != cur.Meta["mode"] {
			evidence["mode_before"] = old.Meta["mode"]
			evidence["mode_after"] = cur.Meta["mode"]
		}
	}
	fp := model.Fingerprint(check, key, change, curHash, oldHash)
	return model.Finding{
		ID:             fmt.Sprintf("p1.%s.%s:%s", check, change, subject),
		Phase:          1,
		Category:       "intrusion",
		Severity:       sev,
		Title:          title,
		Subject:        subject,
		Detail:         detail,
		Evidence:       evidence,
		Fingerprint:    fp,
		Recommendation: "Revisar el cambio; si es esperado, correr `qwerty-posture baseline` para aceptarlo.",
		CreatedAt:      now.Format(time.RFC3339),
	}
}

func lineDiff(oldItem, cur model.Item) (added, removed int, preview string) {
	oldSet := map[string]bool{}
	for _, h := range oldItem.LineHashes {
		oldSet[h] = true
	}
	curSet := map[string]bool{}
	for _, h := range cur.LineHashes {
		curSet[h] = true
	}
	for _, h := range cur.LineHashes {
		if !oldSet[h] {
			added++
			if preview == "" {
				for i, ch := range cur.LineHashes {
					if ch == h && i < len(cur.Lines) {
						preview = model.Preview(cur.Lines[i], 80)
						break
					}
				}
				if preview == "" && cur.Meta["preview"] != "" {
					preview = model.Preview(cur.Meta["preview"], 80)
				}
			}
		}
	}
	for _, h := range oldItem.LineHashes {
		if !curSet[h] {
			removed++
		}
	}
	if preview == "" && cur.Meta["preview"] != "" && cur.Hash != oldItem.Hash {
		preview = model.Preview(cur.Meta["preview"], 80)
	}
	return added, removed, preview
}

func copyEvidenceMeta(evidence map[string]any, meta map[string]string) {
	allowed := []string{"path", "key_type", "key_fp", "comment", "remote", "user", "host", "reason", "uid", "shell", "kind", "target", "preview"}
	for _, k := range allowed {
		if v, ok := meta[k]; ok && v != "" {
			evidence[k] = v
		}
	}
}

func severityFor(check, key, change string, cur, old *model.Item) string {
	meta := map[string]string{}
	if cur != nil {
		for k, v := range cur.Meta {
			meta[k] = v
		}
	}
	if old != nil {
		for k, v := range old.Meta {
			if _, ok := meta[k]; !ok {
				meta[k] = v
			}
		}
	}
	switch check {
	case "files.authorized_keys":
		if change == "added" {
			return "high"
		}
		if change == "removed" {
			return "medium"
		}
		// modified: cambio de opciones/contenido high, sólo modo medium
		if cur != nil && old != nil && cur.Hash == old.Hash && cur.Meta["mode"] != old.Meta["mode"] {
			return "medium"
		}
		return "high"
	case "files.cron", "files.local_d", "files.sudoers":
		if change == "removed" {
			return "medium"
		}
		return "high"
	case "files.sway_autostart":
		if strings.HasPrefix(key, "sway.exec:") {
			if change == "removed" {
				return "medium"
			}
			return "high"
		}
		if change == "modified" {
			return "medium"
		}
		if change == "removed" {
			return "medium"
		}
		return "high"
	case "files.ld_preload":
		if change == "removed" {
			return "medium"
		}
		return "high"
	case "system.users":
		switch change {
		case "added":
			if meta["uid"] == "0" && key != "user:root" {
				return "critical"
			}
			if meta["login"] == "true" {
				return "high"
			}
			return "info"
		case "removed":
			return "medium"
		default:
			return "medium"
		}
	case "system.modules":
		if change == "added" {
			return "low"
		}
		if change == "removed" {
			return "info"
		}
		return "low"
	case "system.systemd_units":
		if change == "removed" {
			return "medium"
		}
		return "high"
	case "gentoo.equery":
		if change == "removed" {
			return "info"
		}
		if meta["reason"] == "checksum" {
			return "high"
		}
		return "low"
	case "system.logins":
		if strings.HasPrefix(key, "fail:") {
			if change == "removed" {
				return "info"
			}
			return "low"
		}
		if change == "added" {
			if meta["remote"] == "true" {
				return "medium"
			}
			return "info"
		}
		if change == "removed" {
			return "medium"
		}
		return "info"
	}
	return "medium"
}

func titleFor(check, key, change string) string {
	base := map[string]string{
		"files.authorized_keys":  "Clave SSH",
		"files.cron":             "Archivo de cron",
		"files.local_d":          "Script de local.d",
		"files.sway_autostart":   "Autostart de sway",
		"files.sudoers":          "Archivo sudoers",
		"files.ld_preload":       "ld.so.preload",
		"system.users":           "Usuario",
		"system.modules":         "Módulo cargado",
		"system.systemd_units":   "Unidad systemd",
		"gentoo.equery":          "Mismatch de checksum en paquetes",
		"system.logins":          "Registro de login",
	}[check]
	if base == "" {
		base = "Item"
	}
	if check == "files.sway_autostart" && strings.HasPrefix(key, "sway.exec:") {
		base = "Línea exec de sway"
	}
	if check == "system.logins" && strings.HasPrefix(key, "fail:") {
		base = "Fuente de intentos fallidos"
	}
	switch change {
	case "added":
		return base + " nueva"
	case "removed":
		return base + " removida"
	default:
		return base + " modificada"
	}
}

func detailFor(check, key, change string, cur, old *model.Item) string {
	switch change {
	case "added":
		return fmt.Sprintf("Apareció %s respecto del baseline (%s).", key, check)
	case "removed":
		return fmt.Sprintf("Desapareció %s respecto del baseline (%s).", key, check)
	default:
		if cur != nil && old != nil {
			if cur.Meta["mode"] != "" && old.Meta["mode"] != "" && cur.Meta["mode"] != old.Meta["mode"] && cur.Hash == old.Hash {
				return fmt.Sprintf("Cambió el modo de %s: %s → %s.", key, old.Meta["mode"], cur.Meta["mode"])
			}
			added, removed, _ := lineDiff(*old, *cur)
			if added > 0 || removed > 0 {
				return fmt.Sprintf("El contenido de %s cambió (+%d/-%d líneas).", key, added, removed)
			}
		}
		return fmt.Sprintf("El hash de %s cambió respecto del baseline (%s).", key, check)
	}
}

func sortPhase1Findings(findings []model.Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		ra, rb := model.SeverityRank(a.Severity), model.SeverityRank(b.Severity)
		if ra != rb {
			return ra > rb
		}
		ca := fmt.Sprint(a.Evidence["check"])
		cb := fmt.Sprint(b.Evidence["check"])
		if ca != cb {
			return ca < cb
		}
		return a.Subject < b.Subject
	})
}
