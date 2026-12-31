package feeds_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/feeds"
	"github.com/ldgnu/qwerty-posture/internal/testutil"
)

func fixtureBytes(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(testutil.RepoRoot(), "testdata", "fixtures", rel))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseKEV(t *testing.T) {
	doc, err := feeds.ParseKEV(fixtureBytes(t, "feeds/kev.json"))
	if err != nil || doc == nil || len(doc.Vulnerabilities) != 3 {
		t.Fatalf("parse KEV: %v %+v", err, doc)
	}
	if doc.Vulnerabilities[0].CVEID != "CVE-2024-0001" {
		t.Fatalf("cve inesperado: %+v", doc.Vulnerabilities[0])
	}
	for _, bad := range [][]byte{nil, []byte("{bad"), []byte(`{"title":"x"}`), []byte(`{"vulnerabilities":"no"}`)} {
		if _, err := feeds.ParseKEV(bad); err == nil {
			t.Fatalf("esperaba error para %q", bad)
		}
	}
}

func TestParseEPSSGZ(t *testing.T) {
	data := fixtureBytes(t, "feeds/epss.csv.gz")
	needed := map[string]bool{"CVE-2024-0001": true}
	scores, meta, err := feeds.ParseEPSSGZ(bytes.NewReader(data), needed)
	if err != nil {
		t.Fatal(err)
	}
	if len(scores) != 1 {
		t.Fatalf("scores=%v", scores)
	}
	e := scores["CVE-2024-0001"]
	if !e.HasScore || e.Score != 0.91 || !e.HasPercentile || e.Percentile != 0.99 {
		t.Fatalf("entry=%+v", e)
	}
	if meta.ScoreDate != "2026-12-30T00:00:00Z" || meta.ModelVersion != "v2026.12.30" || meta.Rows != 3 {
		t.Fatalf("meta=%+v", meta)
	}
	all, _, err := feeds.ParseEPSSGZ(bytes.NewReader(data), nil)
	if err != nil || len(all) != 3 {
		t.Fatalf("all scores=%d err=%v", len(all), err)
	}
	if _, _, err := feeds.ParseEPSSGZ(bytes.NewReader(fixtureBytes(t, "feeds/epss-corrupt.gz")), nil); err == nil {
		t.Fatal("esperaba error con gzip corrupto")
	}
}

func TestManagerKEVRefresh304StaleAndCorrupt(t *testing.T) {
	kevBody := fixtureBytes(t, "feeds/kev.json")
	mode := "ok"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "ok":
			w.Header().Set("ETag", `"v1"`)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(kevBody)
		case "304":
			if r.Header.Get("If-None-Match") != `"v1"` {
				t.Errorf("If-None-Match=%q", r.Header.Get("If-None-Match"))
			}
			w.WriteHeader(http.StatusNotModified)
		case "500":
			w.WriteHeader(http.StatusInternalServerError)
		case "corrupt":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{no es json"))
		}
	}))
	defer srv.Close()

	cache := t.TempDir()
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	m := feeds.NewManager(cache, func() time.Time { return now }, false, "test")
	m.KEVURL = srv.URL
	m.Timeout = 2 * time.Second

	f1 := m.GetKEV(context.Background())
	if f1.Info.Source != "network" || len(f1.Entries) != 3 {
		t.Fatalf("primera carga: source=%s entries=%d warns=%v", f1.Info.Source, len(f1.Entries), f1.Info.Warnings)
	}
	bodyPath := filepath.Join(cache, "kev.json")
	st, err := os.Stat(bodyPath)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("cache KEV perms/err: %v %v", st, err)
	}
	if _, err := feeds.ReadMeta(filepath.Join(cache, "kev.meta.json")); err != nil {
		t.Fatalf("meta KEV: %v", err)
	}
	f2 := m.GetKEV(context.Background())
	if f2.Info.Source != "cache" || f2.Info.Stale {
		t.Fatalf("segunda carga debía ser cache fresca: %+v", f2.Info)
	}
	// stale + 304 actualiza fetched_at sin tocar body
	now = now.Add(25 * time.Hour)
	mode = "304"
	f3 := m.GetKEV(context.Background())
	if f3.Info.Source != "network" || f3.Info.Stale || len(f3.Entries) != 3 {
		t.Fatalf("304 inesperado: %+v", f3.Info)
	}
	after304, _ := os.ReadFile(bodyPath)
	if !bytes.Equal(after304, kevBody) {
		t.Fatal("304 no debe alterar el body")
	}
	// error HTTP con cache fresca? avanzamos para forzar refresh
	now = now.Add(25 * time.Hour)
	mode = "500"
	f4 := m.GetKEV(context.Background())
	if f4.Info.Source != "cache" || !f4.Info.Stale || len(f4.Entries) != 3 {
		t.Fatalf("500 debía usar cache stale: %+v", f4.Info)
	}
	if len(f4.Info.Warnings) == 0 {
		t.Fatal("esperaba warning por fallo de refresh")
	}
	// respuesta corrupta no pisa cache
	now = now.Add(25 * time.Hour)
	mode = "corrupt"
	f5 := m.GetKEV(context.Background())
	if f5.Info.Source != "cache" || len(f5.Entries) != 3 {
		t.Fatalf("corrupta debía conservar cache: %+v", f5.Info)
	}
	if !bytes.Equal(mustRead(t, bodyPath), kevBody) {
		t.Fatal("cache fue pisada por respuesta corrupta")
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestManagerKEVOfflineAndMissing(t *testing.T) {
	cache := t.TempDir()
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	m := feeds.NewManager(cache, func() time.Time { return now }, true, "test")
	f := m.GetKEV(context.Background())
	if f.Info.Source != "missing" || len(f.Info.Warnings) == 0 {
		t.Fatalf("offline sin cache debía missing+warn: %+v", f.Info)
	}
	// cache stale offline
	body := fixtureBytes(t, "feeds/kev.json")
	if err := os.WriteFile(filepath.Join(cache, "kev.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	meta := &feeds.Meta{SchemaVersion: 1, FetchedAt: now.Add(-30 * time.Hour).Format(time.RFC3339), Status: "ok"}
	if err := feeds.WriteMeta(filepath.Join(cache, "kev.meta.json"), meta); err != nil {
		t.Fatal(err)
	}
	f2 := m.GetKEV(context.Background())
	if f2.Info.Source != "cache" || !f2.Info.Stale || len(f2.Entries) != 3 || len(f2.Info.Warnings) == 0 {
		t.Fatalf("offline cache stale inesperado: %+v entries=%d", f2.Info, len(f2.Entries))
	}
}

func TestManagerEPSSRefreshAndOffline(t *testing.T) {
	gz := fixtureBytes(t, "feeds/epss.csv.gz")
	mode := "ok"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode == "500" {
			w.WriteHeader(500)
			return
		}
		w.Header().Set("ETag", `"e1"`)
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(gz)
	}))
	defer srv.Close()
	cache := t.TempDir()
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	m := feeds.NewManager(cache, func() time.Time { return now }, false, "test")
	m.EPSSURL = srv.URL
	needed := map[string]bool{"CVE-2024-0001": true, "CVE-2024-1234": true}
	e1 := m.GetEPSS(context.Background(), needed)
	if e1.Info.Source != "network" || len(e1.Scores) != 2 {
		t.Fatalf("epss network: %+v scores=%d", e1.Info, len(e1.Scores))
	}
	if e1.Scores["CVE-2024-1234"].Score != 0.05 {
		t.Fatalf("score 1234=%+v", e1.Scores["CVE-2024-1234"])
	}
	if _, err := os.Stat(filepath.Join(cache, "epss.csv.gz")); err != nil {
		t.Fatal("no se guardó cache EPSS")
	}
	e2 := m.GetEPSS(context.Background(), needed)
	if e2.Info.Source != "cache" || e2.Info.Stale {
		t.Fatalf("epss cache: %+v", e2.Info)
	}
	now = now.Add(30 * time.Hour)
	mode = "500"
	e3 := m.GetEPSS(context.Background(), needed)
	if e3.Info.Source != "cache" || !e3.Info.Stale || len(e3.Scores) != 2 {
		t.Fatalf("epss 500 debía usar cache stale: %+v", e3.Info)
	}
	emptyCache := t.TempDir()
	off := feeds.NewManager(emptyCache, func() time.Time { return now }, true, "test")
	e4 := off.GetEPSS(context.Background(), needed)
	if e4.Info.Source != "missing" || len(e4.Info.Warnings) == 0 {
		t.Fatalf("epss offline sin cache: %+v", e4.Info)
	}
	// cache corrupta se ignora
	badCache := t.TempDir()
	_ = os.WriteFile(filepath.Join(badCache, "epss.csv.gz"), []byte("basura"), 0o600)
	_ = feeds.WriteMeta(filepath.Join(badCache, "epss.meta.json"), &feeds.Meta{SchemaVersion: 1, Status: "ok", FetchedAt: now.Format(time.RFC3339)})
	off2 := feeds.NewManager(badCache, func() time.Time { return now }, true, "test")
	e5 := off2.GetEPSS(context.Background(), needed)
	if e5.Info.Source != "missing" {
		t.Fatalf("cache corrupta debía ser missing: %+v", e5.Info)
	}
}

func TestFetchLimitsAndCacheLock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" || !strings.Contains(r.Header.Get("User-Agent"), "qwerty-posture/") {
			t.Errorf("User-Agent inesperado: %q", r.Header.Get("User-Agent"))
		}
		_, _ = w.Write(bytes.Repeat([]byte("a"), 100))
	}))
	defer srv.Close()
	if _, err := feeds.Fetch(context.Background(), feeds.HTTPOptions{URL: srv.URL, Version: "x", MaxBytes: 10}); err == nil {
		t.Fatal("esperaba error por límite de tamaño")
	}
	if resp, err := feeds.Fetch(context.Background(), feeds.HTTPOptions{URL: srv.URL, Version: "x", MaxBytes: 200}); err != nil || len(resp.Body) != 100 {
		t.Fatalf("fetch normal: %v", err)
	}
	lockPath := filepath.Join(t.TempDir(), "feed.lock")
	rel, err := feeds.AcquireLock(lockPath, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := feeds.AcquireLock(lockPath, 100*time.Millisecond); err == nil {
		t.Fatal("segundo lock debía fallar")
	}
	rel()
	rel2, err := feeds.AcquireLock(lockPath, 100*time.Millisecond)
	if err != nil {
		t.Fatalf("lock tras release: %v", err)
	}
	rel2()
}
