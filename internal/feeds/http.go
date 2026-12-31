package feeds

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

const maxFeedBytes = 64 * 1024 * 1024

type HTTPOptions struct {
	URL          string
	ETag         string
	LastModified string
	Version      string
	Timeout      time.Duration
	MaxBytes     int64
}

type HTTPResponse struct {
	StatusCode   int
	NotModified  bool
	Body         []byte
	ETag         string
	LastModified string
}

// Fetch hace un GET acotado con timeout, User-Agent e If-None-Match/If-Modified-Since.
func Fetch(ctx context.Context, opts HTTPOptions) (*HTTPResponse, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = maxFeedBytes
	}
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, opts.URL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "qwerty-posture/"+opts.Version)
	if opts.ETag != "" {
		req.Header.Set("If-None-Match", opts.ETag)
	}
	if opts.LastModified != "" {
		req.Header.Set("If-Modified-Since", opts.LastModified)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out := &HTTPResponse{
		StatusCode:   resp.StatusCode,
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
	}
	if resp.StatusCode == http.StatusNotModified {
		out.NotModified = true
		return out, nil
	}
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	limited := io.LimitReader(resp.Body, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("respuesta supera el límite de %d bytes", maxBytes)
	}
	if resp.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("Content-Encoding gzip inválido: %w", err)
		}
		unzipped, err := io.ReadAll(io.LimitReader(zr, maxBytes+1))
		_ = zr.Close()
		if err != nil {
			return nil, err
		}
		if int64(len(unzipped)) > maxBytes {
			return nil, fmt.Errorf("respuesta descomprimida supera el límite de %d bytes", maxBytes)
		}
		data = unzipped
	}
	out.Body = data
	return out, nil
}
