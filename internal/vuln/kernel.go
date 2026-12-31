package vuln

import (
	"sort"
	"strings"

	"github.com/ldgnu/qwerty-posture/internal/feeds"
	"github.com/ldgnu/qwerty-posture/internal/model"
)

func isKernelKEVEntry(e feeds.KEVEntry) bool {
	combined := strings.ToLower(strings.TrimSpace(e.VendorProject + " " + e.Product))
	return strings.Contains(combined, "linux kernel")
}

// KEVKernelEntries cuenta entradas KEV de Linux Kernel sin afirmar afectación.
func KEVKernelEntries(doc *feeds.KEVDocument) (int, []string, string) {
	if doc == nil {
		return 0, nil, ""
	}
	var cves []string
	latest := ""
	for _, e := range doc.Vulnerabilities {
		if !isKernelKEVEntry(e) {
			continue
		}
		if e.CVEID != "" {
			cves = append(cves, e.CVEID)
		}
		if e.DateAdded > latest {
			latest = e.DateAdded
		}
	}
	sort.Strings(cves)
	return len(cves), cves, latest
}

// BuildKernelInfo arma la sección kernel con contexto KEV y CVEs locales.
func BuildKernelInfo(release, localSource string, localCVEs []string, kevDoc *feeds.KEVDocument) (model.KernelInfo, []string) {
	seen := map[string]bool{}
	var cves []string
	for _, c := range localCVEs {
		c = strings.ToUpper(strings.TrimSpace(c))
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		cves = append(cves, c)
	}
	sort.Strings(cves)
	count, kevCVEs, latest := KEVKernelEntries(kevDoc)
	if cves == nil {
		cves = []string{}
	}
	if localSource == "" || localSource == "none" {
		localSource = "none"
	}
	info := model.KernelInfo{
		Release:          release,
		LocalSource:      localSource,
		CVEs:             cves,
		KEVKernelEntries: count,
		KEVKernelCVEs:    kevCVEs,
		LatestKEVAdded:   latest,
	}
	var warnings []string
	if localSource == "none" {
		warnings = append(warnings, "kernel: no hay fuente local de CVE de kernel; KEV kernel "+itoa(count)+" entradas")
	}
	return info, warnings
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
