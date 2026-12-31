package vuln

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/env"
	"github.com/ldgnu/qwerty-posture/internal/feeds"
	"github.com/ldgnu/qwerty-posture/internal/guard"
	"github.com/ldgnu/qwerty-posture/internal/model"
)

type DebsecanEntry struct {
	ID       string
	Packages []string
}

var debsecanLineRe = regexp.MustCompile(`^(CVE-[0-9]{4}-[0-9]{4,}|TEMP-[0-9A-Fa-f-]+|DSA-[0-9]+(-[0-9]+)?)\b(.*)$`)

func ParseDebsecan(data []byte) ([]DebsecanEntry, int) {
	byID := map[string]map[string]bool{}
	ignored := 0
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimRight(raw, "\r")
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		m := debsecanLineRe.FindStringSubmatch(trim)
		if m == nil {
			ignored++
			continue
		}
		id := m[1]
		rest := m[len(m)-1]
		if byID[id] == nil {
			byID[id] = map[string]bool{}
		}
		for _, p := range strings.Fields(rest) {
			byID[id][p] = true
		}
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	entries := make([]DebsecanEntry, 0, len(ids))
	for _, id := range ids {
		var pkgs []string
		for p := range byID[id] {
			pkgs = append(pkgs, p)
		}
		sort.Strings(pkgs)
		entries = append(entries, DebsecanEntry{ID: id, Packages: pkgs})
	}
	return entries, ignored
}

func debsecanPaths(cacheDir, suite string) (string, string) {
	return filepath.Join(cacheDir, "debsecan-"+suite+".txt"),
		filepath.Join(cacheDir, "debsecan-"+suite+".meta.json")
}

// RunDebsecan usa cache TTL 24h o ejecuta debsecan --suite <suite> --format simple.
// ok=false indica que no hay datos y el llamador puede caer a apt.
func RunDebsecan(ctx context.Context, runner guard.Runner, cacheDir, suite string, noNetwork bool, now time.Time) ([]DebsecanEntry, model.DebsecanInfo, []string, bool) {
	info := model.DebsecanInfo{Status: "skipped", Suite: suite}
	var warnings []string
	bodyPath, metaPath := debsecanPaths(cacheDir, suite)
	meta, metaErr := feeds.ReadMeta(metaPath)
	body, bodyErr := os.ReadFile(bodyPath)
	cacheValid := metaErr == nil && bodyErr == nil
	var cacheEntries []DebsecanEntry
	ignored := 0
	if cacheValid {
		cacheEntries, ignored = ParseDebsecan(body)
	}
	age := time.Duration(0)
	if cacheValid {
		age = feeds.MetaAge(meta, now)
	}
	staleCache := func(reason string) ([]DebsecanEntry, model.DebsecanInfo, []string, bool) {
		if cacheValid {
			warnings = append(warnings, fmt.Sprintf("debsecan: %s; uso cache de hace %.1fh", reason, float64(age)/float64(time.Hour)))
			info.Status = "ok"
			info.Source = "cache"
			info.Count = len(cacheEntries)
			info.IgnoredLines = ignored
			info.Warnings = warnings
			return cacheEntries, info, warnings, true
		}
		info.Status = "skipped"
		info.Reason = reason
		warnings = append(warnings, fmt.Sprintf("debsecan: %s; sin cache disponible", reason))
		info.Warnings = warnings
		return nil, info, warnings, false
	}

	if cacheValid && feeds.IsFresh(meta, now, feeds.DefaultTTL) {
		info.Status = "ok"
		info.Source = "cache"
		info.Count = len(cacheEntries)
		info.IgnoredLines = ignored
		return cacheEntries, info, warnings, true
	}
	if noNetwork {
		if cacheValid {
			warnings = append(warnings, fmt.Sprintf("debsecan: sin red; uso cache de hace %.1fh", float64(age)/float64(time.Hour)))
			info.Status = "ok"
			info.Source = "cache"
			info.Count = len(cacheEntries)
			info.IgnoredLines = ignored
			info.Warnings = warnings
			return cacheEntries, info, warnings, true
		}
		return staleCache("no_cache_no_network")
	}
	if runner == nil {
		return staleCache("sin_runner")
	}
	if _, err := runner.LookPath("debsecan"); err != nil {
		return staleCache("not_found")
	}
	res, err := guard.RunWithTimeout(ctx, runner, 45*time.Second, "debsecan", "--suite", suite, "--format", "simple")
	if res.TimedOut || errors.Is(err, context.DeadlineExceeded) {
		return staleCache("timeout")
	}
	if err != nil {
		return staleCache("error_" + err.Error())
	}
	if res.ExitCode != 0 && len(strings.TrimSpace(string(res.Stdout))) == 0 {
		return staleCache(fmt.Sprintf("exit_%d", res.ExitCode))
	}
	if res.ExitCode != 0 {
		warnings = append(warnings, fmt.Sprintf("debsecan salió con código %d; uso su salida igual", res.ExitCode))
	}
	entries, ignored := ParseDebsecan(res.Stdout)
	if ignored > 0 {
		warnings = append(warnings, fmt.Sprintf("debsecan: %d líneas no reconocidas", ignored))
	}
	newMeta := &feeds.Meta{
		SchemaVersion: feeds.SchemaVersion,
		SourceURL:     "debsecan",
		FetchedAt:     now.Format(time.RFC3339),
		LastCheckedAt: now.Format(time.RFC3339),
		SHA256:        feeds.SHA256Hex(res.Stdout),
		Bytes:         int64(len(res.Stdout)),
		Status:        "ok",
		ParserVersion: feeds.ParserVersion,
		Suite:         suite,
		ExitCode:      res.ExitCode,
		Count:         len(entries),
	}
	writeWarn := false
	if err := feeds.WriteAtomic(bodyPath, res.Stdout, 0o600); err != nil {
		writeWarn = true
	}
	if err := feeds.WriteMeta(metaPath, newMeta); err != nil {
		writeWarn = true
	}
	if writeWarn {
		warnings = append(warnings, "debsecan: no pude guardar la cache")
	}
	info.Status = "ok"
	info.Source = "network"
	info.Count = len(entries)
	info.IgnoredLines = ignored
	info.Warnings = warnings
	return entries, info, warnings, true
}

// SuiteFor deriva la suite Debian/Ubuntu desde os-release.
func SuiteFor(osr env.OSRelease) (string, error) {
	if osr.VersionCodename != "" {
		return strings.ToLower(strings.TrimSpace(osr.VersionCodename)), nil
	}
	if s, err := env.DebianSuiteForVersion(osr.VersionID); err == nil {
		return s, nil
	}
	switch strings.TrimSpace(osr.VersionID) {
	case "24.04":
		return "noble", nil
	case "22.04":
		return "jammy", nil
	case "20.04":
		return "focal", nil
	}
	return "", fmt.Errorf("no pude derivar suite de %s %q", osr.ID, osr.VersionID)
}
