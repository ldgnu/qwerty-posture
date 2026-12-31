package feeds

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type EPSSEntry struct {
	CVE           string
	Score         float64
	HasScore      bool
	Percentile    float64
	HasPercentile bool
}

type EPSSParsedMeta struct {
	ScoreDate    string
	ModelVersion string
	Rows         int
}

type EPSSFeed struct {
	Scores map[string]EPSSEntry
	Info   FeedInfo
	Meta   EPSSParsedMeta
}

var (
	epssScoreDateRe = regexp.MustCompile(`score_date:\s*([^,\s]+)`)
	epssModelRe     = regexp.MustCompile(`model_version:\s*([^,\s]+)`)
)

// ParseEPSSGZ parsea el gzip streaming de EPSS y filtra por needed (si needed != nil).
func ParseEPSSGZ(r io.Reader, needed map[string]bool) (map[string]EPSSEntry, EPSSParsedMeta, error) {
	var outMeta EPSSParsedMeta
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, outMeta, fmt.Errorf("EPSS gzip inválido: %w", err)
	}
	defer zr.Close()
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	out := map[string]EPSSEntry{}
	headerSeen := false
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.HasPrefix(line, "#") {
			if m := epssScoreDateRe.FindStringSubmatch(line); m != nil {
				outMeta.ScoreDate = m[1]
			}
			if m := epssModelRe.FindStringSubmatch(line); m != nil {
				outMeta.ModelVersion = m[1]
			}
			continue
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		if !headerSeen {
			parts := strings.Split(line, ",")
			if len(parts) < 3 {
				return nil, outMeta, fmt.Errorf("EPSS header inválido: %q", line)
			}
			h0 := strings.ToLower(strings.TrimSpace(strings.Trim(parts[0], `"`)))
			h1 := strings.ToLower(strings.TrimSpace(strings.Trim(parts[1], `"`)))
			h2 := strings.ToLower(strings.TrimSpace(strings.Trim(parts[2], `"`)))
			if h0 != "cve" || h1 != "epss" || h2 != "percentile" {
				return nil, outMeta, fmt.Errorf("EPSS header inesperado: %q", line)
			}
			headerSeen = true
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 3 {
			continue
		}
		cve := strings.TrimSpace(strings.Trim(parts[0], `"`))
		if cve == "" {
			continue
		}
		outMeta.Rows++
		if needed != nil {
			if !needed[cve] {
				continue
			}
		}
		score, err1 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
		pct, err2 := strconv.ParseFloat(strings.TrimSpace(parts[2]), 64)
		if err1 != nil && err2 != nil {
			continue
		}
		e := EPSSEntry{CVE: cve}
		if err1 == nil {
			e.Score = score
			e.HasScore = true
		}
		if err2 == nil {
			e.Percentile = pct
			e.HasPercentile = true
		}
		out[cve] = e
	}
	if err := sc.Err(); err != nil {
		return nil, outMeta, fmt.Errorf("error leyendo EPSS: %w", err)
	}
	if !headerSeen {
		return nil, outMeta, errors.New("EPSS sin header")
	}
	return out, outMeta, nil
}

func (m *Manager) epssPaths() (string, string) {
	return filepath.Join(m.CacheDir, "epss.csv.gz"), filepath.Join(m.CacheDir, "epss.meta.json")
}

// GetEPSS lee/refresca el feed EPSS y devuelve sólo los CVEs pedidos.
func (m *Manager) GetEPSS(ctx context.Context, needed map[string]bool) EPSSFeed {
	now := m.now()
	ttl := m.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	bodyPath, metaPath := m.epssPaths()
	meta, metaErr := ReadMeta(metaPath)
	body, bodyErr := os.ReadFile(bodyPath)
	var cachedParsed map[string]EPSSEntry
	var cachedPMeta EPSSParsedMeta
	var parseErr error
	cacheValid := metaErr == nil && bodyErr == nil
	if cacheValid {
		cachedParsed, cachedPMeta, parseErr = ParseEPSSGZ(bytes.NewReader(body), needed)
		if parseErr != nil {
			cacheValid = false
		}
	}
	age := time.Duration(0)
	if cacheValid {
		age = MetaAge(meta, now)
	}
	ageHours := float64(age) / float64(time.Hour)
	var baseWarn []string
	if (metaErr != nil || bodyErr != nil || parseErr != nil) && !(errors.Is(metaErr, os.ErrNotExist) || errors.Is(bodyErr, os.ErrNotExist)) {
		if metaErr == nil || bodyErr == nil {
			baseWarn = append(baseWarn, "feeds: cache EPSS corrupta; la ignoro")
		}
	}

	makeFeed := func(source string, scores map[string]EPSSEntry, pm EPSSParsedMeta, meta *Meta, stale bool, extra []string) EPSSFeed {
		info := FeedInfo{
			Source:   source,
			AgeHours: ageHours,
			Stale:    stale,
			Warnings: append(append([]string{}, baseWarn...), extra...),
			ScoreDate: pm.ScoreDate,
		}
		if meta != nil {
			info.FetchedAt = meta.FetchedAt
			if info.ScoreDate == "" {
				info.ScoreDate = meta.ScoreDate
			}
		}
		if scores == nil {
			scores = map[string]EPSSEntry{}
		}
		return EPSSFeed{Scores: scores, Info: info, Meta: pm}
	}

	if cacheValid && IsFresh(meta, now, ttl) {
		return makeFeed("cache", cachedParsed, cachedPMeta, meta, false, nil)
	}
	if m.NoNetwork {
		if cacheValid {
			stale := !IsFresh(meta, now, ttl)
			var w []string
			if stale {
				w = append(w, fmt.Sprintf("feeds: cache EPSS de hace %.1fh, sin red", ageHours))
			}
			return makeFeed("cache", cachedParsed, cachedPMeta, meta, stale, w)
		}
		return makeFeed("missing", nil, EPSSParsedMeta{}, meta, true, []string{"sin cache de feeds EPSS (--no-network)"})
	}

	release, lockErr := AcquireLock(filepath.Join(m.CacheDir, "feed.lock"), 2*time.Second)
	if lockErr != nil {
		if cacheValid {
			return makeFeed("cache", cachedParsed, cachedPMeta, meta, !IsFresh(meta, now, ttl), []string{"feeds: otro proceso refresca feeds; uso cache"})
		}
		return makeFeed("missing", nil, EPSSParsedMeta{}, nil, true, []string{"feeds: no pude tomar lock de feeds"})
	}
	defer release()
	// Releer cache tras lock.
	if meta2, err := ReadMeta(metaPath); err == nil {
		if body2, err2 := os.ReadFile(bodyPath); err2 == nil {
			if scores2, pm2, err3 := ParseEPSSGZ(bytes.NewReader(body2), needed); err3 == nil {
				meta, body, cachedParsed, cachedPMeta, cacheValid = meta2, body2, scores2, pm2, true
				age = MetaAge(meta, now)
				ageHours = float64(age) / float64(time.Hour)
				if IsFresh(meta, now, ttl) {
					return makeFeed("cache", cachedParsed, cachedPMeta, meta, false, nil)
				}
			}
		}
	}

	opts := HTTPOptions{URL: m.EPSSURL, Version: m.Version, Timeout: m.Timeout}
	if cacheValid && meta != nil {
		opts.ETag = meta.ETag
		opts.LastModified = meta.LastModified
	}
	resp, err := Fetch(ctx, opts)
	if err != nil {
		if cacheValid {
			return makeFeed("cache", cachedParsed, cachedPMeta, meta, true, []string{fmt.Sprintf("feeds: fallo refresh EPSS (%v); uso cache de hace %.1fh", err, ageHours)})
		}
		return makeFeed("missing", nil, EPSSParsedMeta{}, nil, true, []string{fmt.Sprintf("feeds: fallo refresh EPSS (%v); sin cache", err)})
	}
	if resp.NotModified && cacheValid {
		meta.FetchedAt = now.Format(time.RFC3339)
		meta.LastCheckedAt = meta.FetchedAt
		meta.Status = "ok"
		if resp.ETag != "" {
			meta.ETag = resp.ETag
		}
		if resp.LastModified != "" {
			meta.LastModified = resp.LastModified
		}
		_ = WriteMeta(metaPath, meta)
		ageHours = 0
		return makeFeed("network", cachedParsed, cachedPMeta, meta, false, nil)
	}
	if resp.NotModified && !cacheValid {
		return makeFeed("missing", nil, EPSSParsedMeta{}, nil, true, []string{"feeds: EPSS 304 sin cache local"})
	}
	scores, pm, err := ParseEPSSGZ(bytes.NewReader(resp.Body), needed)
	if err != nil {
		if cacheValid {
			return makeFeed("cache", cachedParsed, cachedPMeta, meta, true, []string{fmt.Sprintf("feeds: EPSS inválido (%v); conservo cache anterior", err)})
		}
		return makeFeed("missing", nil, EPSSParsedMeta{}, nil, true, []string{fmt.Sprintf("feeds: EPSS inválido (%v); sin cache", err)})
	}
	newMeta := &Meta{
		SchemaVersion: SchemaVersion,
		SourceURL:     m.EPSSURL,
		FetchedAt:     now.Format(time.RFC3339),
		LastCheckedAt: now.Format(time.RFC3339),
		ETag:          resp.ETag,
		LastModified:  resp.LastModified,
		SHA256:        SHA256Hex(resp.Body),
		Bytes:         int64(len(resp.Body)),
		Status:        "ok",
		ParserVersion: ParserVersion,
		ScoreDate:     pm.ScoreDate,
		ModelVersion:  pm.ModelVersion,
		Rows:          pm.Rows,
	}
	if err := WriteAtomic(bodyPath, resp.Body, 0o600); err != nil {
		if cacheValid {
			return makeFeed("cache", cachedParsed, cachedPMeta, meta, true, []string{fmt.Sprintf("feeds: no pude guardar EPSS (%v); uso cache anterior", err)})
		}
		return makeFeed("missing", nil, EPSSParsedMeta{}, nil, true, []string{fmt.Sprintf("feeds: no pude guardar EPSS (%v)", err)})
	}
	if err := WriteMeta(metaPath, newMeta); err != nil {
		return makeFeed("missing", nil, EPSSParsedMeta{}, nil, true, []string{fmt.Sprintf("feeds: no pude guardar meta EPSS (%v)", err)})
	}
	ageHours = 0
	return makeFeed("network", scores, pm, newMeta, false, nil)
}
