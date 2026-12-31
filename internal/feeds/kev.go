package feeds

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	DefaultKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultEPSSURL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
)

type KEVEntry struct {
	CVEID                       string `json:"cveID"`
	VendorProject               string `json:"vendorProject"`
	Product                     string `json:"product"`
	VulnerabilityName           string `json:"vulnerabilityName"`
	DateAdded                   string `json:"dateAdded"`
	DueDate                     string `json:"dueDate"`
	KnownRansomwareCampaignUse  string `json:"knownRansomwareCampaignUse"`
	RequiredAction              string `json:"requiredAction"`
	Notes                       string `json:"notes"`
}

type KEVDocument struct {
	Title           string     `json:"title"`
	CatalogVersion  string     `json:"catalogVersion"`
	DateReleased    string     `json:"dateReleased"`
	Count           int        `json:"count"`
	Vulnerabilities []KEVEntry `json:"vulnerabilities"`
}

type KEVFeed struct {
	Entries map[string]KEVEntry
	Doc     *KEVDocument
	Info    FeedInfo
}

type Manager struct {
	CacheDir  string
	Now       func() time.Time
	NoNetwork bool
	Version   string
	Timeout   time.Duration
	KEVURL    string
	EPSSURL   string
	TTL       time.Duration
}

func NewManager(cacheDir string, now func() time.Time, noNetwork bool, version string) *Manager {
	if version == "" {
		version = "0.1.0"
	}
	return &Manager{
		CacheDir:  cacheDir,
		Now:       now,
		NoNetwork: noNetwork,
		Version:   version,
		Timeout:   15 * time.Second,
		KEVURL:    DefaultKEVURL,
		EPSSURL:   DefaultEPSSURL,
		TTL:       DefaultTTL,
	}
}

func (m *Manager) kevPaths() (string, string) {
	return filepath.Join(m.CacheDir, "kev.json"), filepath.Join(m.CacheDir, "kev.meta.json")
}

func ParseKEV(data []byte) (*KEVDocument, error) {
	if len(data) == 0 {
		return nil, errors.New("KEV vacío")
	}
	var doc KEVDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("KEV JSON inválido: %w", err)
	}
	if doc.Vulnerabilities == nil {
		return nil, errors.New("KEV sin arreglo vulnerabilities")
	}
	return &doc, nil
}

func kevEntries(doc *KEVDocument) map[string]KEVEntry {
	m := make(map[string]KEVEntry, len(doc.Vulnerabilities))
	for _, e := range doc.Vulnerabilities {
		if e.CVEID != "" {
			m[e.CVEID] = e
		}
	}
	return m
}

// GetKEV lee/refresca el feed CISA KEV según TTL, red y cache.
func (m *Manager) GetKEV(ctx context.Context) KEVFeed {
	now := m.now()
	ttl := m.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	bodyPath, metaPath := m.kevPaths()

	meta, metaErr := ReadMeta(metaPath)
	body, bodyErr := os.ReadFile(bodyPath)
	var cachedDoc *KEVDocument
	var cachedErr error
	if bodyErr == nil {
		cachedDoc, cachedErr = ParseKEV(body)
	} else {
		cachedErr = bodyErr
	}
	cacheValid := metaErr == nil && bodyErr == nil && cachedErr == nil
	var warnings []string
	if (metaErr != nil || bodyErr != nil || cachedErr != nil) && (metaErr == nil || bodyErr == nil) {
		if !errors.Is(metaErr, os.ErrNotExist) && !errors.Is(bodyErr, os.ErrNotExist) {
			warnings = append(warnings, "feeds: cache KEV corrupta; la ignoro")
		}
	}
	age := time.Duration(0)
	if cacheValid {
		age = MetaAge(meta, now)
	}
	ageHours := float64(age) / float64(time.Hour)

	makeFeed := func(source string, doc *KEVDocument, meta *Meta, stale bool, extraWarn []string) KEVFeed {
		info := FeedInfo{
			Source:    source,
			AgeHours:  ageHours,
			Stale:     stale,
			FetchedAt: "",
			FeedDate:  "",
			Warnings:  append(append([]string{}, warnings...), extraWarn...),
		}
		if meta != nil {
			info.FetchedAt = meta.FetchedAt
			info.FeedDate = meta.FeedDate
		}
		if doc != nil {
			if info.FeedDate == "" {
				info.FeedDate = doc.DateReleased
			}
			return KEVFeed{Entries: kevEntries(doc), Doc: doc, Info: info}
		}
		return KEVFeed{Entries: map[string]KEVEntry{}, Info: info}
	}

	if cacheValid && IsFresh(meta, now, ttl) {
		return makeFeed("cache", cachedDoc, meta, false, nil)
	}
	if m.NoNetwork {
		if cacheValid {
			stale := !IsFresh(meta, now, ttl)
			var w []string
			if stale {
				w = append(w, fmt.Sprintf("feeds: cache KEV de hace %.1fh, sin red", ageHours))
			}
			return makeFeed("cache", cachedDoc, meta, stale, w)
		}
		return makeFeed("missing", nil, meta, true, []string{"sin cache de feeds KEV (--no-network)"})
	}

	// Refresco con red.
	release, lockErr := AcquireLock(filepath.Join(m.CacheDir, "feed.lock"), 2*time.Second)
	if lockErr != nil {
		if cacheValid {
			return makeFeed("cache", cachedDoc, meta, !IsFresh(meta, now, ttl), []string{"feeds: otro proceso refresca feeds; uso cache"})
		}
		return makeFeed("missing", nil, nil, true, []string{"feeds: no pude tomar lock de feeds"})
	}
	defer release()
	// Releer cache tras tomar lock por si otro proceso terminó el refresh.
	if meta2, err := ReadMeta(metaPath); err == nil {
		if body2, err2 := os.ReadFile(bodyPath); err2 == nil {
			if doc2, err3 := ParseKEV(body2); err3 == nil {
				meta, body, cachedDoc, cacheValid = meta2, body2, doc2, true
				age = MetaAge(meta, now)
				ageHours = float64(age) / float64(time.Hour)
				if IsFresh(meta, now, ttl) {
					return makeFeed("cache", cachedDoc, meta, false, nil)
				}
			}
		}
	}

	opts := HTTPOptions{URL: m.KEVURL, Version: m.Version, Timeout: m.Timeout}
	if cacheValid && meta != nil {
		opts.ETag = meta.ETag
		opts.LastModified = meta.LastModified
	}
	resp, err := Fetch(ctx, opts)
	if err != nil {
		if cacheValid {
			return makeFeed("cache", cachedDoc, meta, true, []string{fmt.Sprintf("feeds: fallo refresh KEV (%v); uso cache de hace %.1fh", err, ageHours)})
		}
		return makeFeed("missing", nil, nil, true, []string{fmt.Sprintf("feeds: fallo refresh KEV (%v); sin cache", err)})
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
		return makeFeed("network", cachedDoc, meta, false, nil)
	}
	if resp.NotModified && !cacheValid {
		return makeFeed("missing", nil, nil, true, []string{"feeds: KEV 304 sin cache local"})
	}
	doc, err := ParseKEV(resp.Body)
	if err != nil {
		if cacheValid {
			return makeFeed("cache", cachedDoc, meta, true, []string{fmt.Sprintf("feeds: KEV inválido (%v); conservo cache anterior", err)})
		}
		return makeFeed("missing", nil, nil, true, []string{fmt.Sprintf("feeds: KEV inválido (%v); sin cache", err)})
	}
	newMeta := &Meta{
		SchemaVersion: SchemaVersion,
		SourceURL:     m.KEVURL,
		FetchedAt:     now.Format(time.RFC3339),
		LastCheckedAt: now.Format(time.RFC3339),
		ETag:          resp.ETag,
		LastModified:  resp.LastModified,
		SHA256:        SHA256Hex(resp.Body),
		Bytes:         int64(len(resp.Body)),
		Status:        "ok",
		ParserVersion: ParserVersion,
		FeedDate:      doc.DateReleased,
		Count:         len(doc.Vulnerabilities),
	}
	if err := WriteAtomic(bodyPath, resp.Body, 0o600); err != nil {
		if cacheValid {
			return makeFeed("cache", cachedDoc, meta, true, []string{fmt.Sprintf("feeds: no pude guardar KEV (%v); uso cache anterior", err)})
		}
		return makeFeed("missing", nil, nil, true, []string{fmt.Sprintf("feeds: no pude guardar KEV (%v)", err)})
	}
	if err := WriteMeta(metaPath, newMeta); err != nil {
		return makeFeed("missing", nil, nil, true, []string{fmt.Sprintf("feeds: no pude guardar meta KEV (%v)", err)})
	}
	ageHours = 0
	return makeFeed("network", doc, newMeta, false, nil)
}
