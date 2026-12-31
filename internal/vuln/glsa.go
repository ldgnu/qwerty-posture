package vuln

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/guard"
	"github.com/ldgnu/qwerty-posture/internal/model"
)

type GLSAItem struct {
	ID       string
	CVEs     []string
	Packages []string
	DumpOK   bool
}

var (
	glsaIDRe     = regexp.MustCompile(`\b(GLSA-)?([0-9]{6}-[0-9]{2})\b`)
	cveRe        = regexp.MustCompile(`CVE-[0-9]{4}-[0-9]{4,}`)
	pkgAtomRe    = regexp.MustCompile(`[a-z0-9][a-z0-9+_.-]*/[a-z0-9][a-z0-9+_.-]*`)
	notAffected  = regexp.MustCompile(`(?i)not affected`)
)

// CheckGLSA ejecuta glsa-check -t affected y glsa-check -d por cada GLSA (máx 20).
func CheckGLSA(ctx context.Context, runner guard.Runner) (model.GLSAInfo, []GLSAItem, []string) {
	info := model.GLSAInfo{Status: "skipped", Affected: []string{}, Source: "glsa-check"}
	var warnings []string
	if runner == nil {
		info.Reason = "sin runner"
		warnings = append(warnings, "glsa-check: sin runner")
		return info, nil, warnings
	}
	if _, err := runner.LookPath("glsa-check"); err != nil {
		info.Status = "skipped"
		info.Reason = "not_found"
		warnings = append(warnings, "glsa-check no disponible; fase 2 Gentoo degradada")
		return info, nil, warnings
	}
	res, err := guard.RunWithTimeout(ctx, runner, 20*time.Second, "glsa-check", "-t", "affected")
	combined := string(res.Stdout) + "\n" + string(res.Stderr)
	if err != nil || res.TimedOut || errors.Is(err, context.DeadlineExceeded) {
		if res.TimedOut || errors.Is(err, context.DeadlineExceeded) {
			info.Status = "timeout"
			info.Reason = "timeout glsa-check -t"
			warnings = append(warnings, "glsa-check: timeout consultando GLSAs")
		} else {
			info.Status = "error"
			info.Reason = err.Error()
			warnings = append(warnings, "glsa-check: error ejecutando glsa-check -t")
		}
		return info, nil, warnings
	}
	ids := parseGLSAIDs(combined)
	if len(ids) == 0 && res.ExitCode != 0 {
		if notAffected.MatchString(combined) {
			info.Status = "ok"
			info.Affected = []string{}
			return info, nil, warnings
		}
		lower := strings.ToLower(combined)
		if strings.Contains(lower, "unable to") || strings.Contains(lower, "permission denied") || strings.Contains(lower, "error") {
			info.Status = "degraded"
			info.Reason = "glsa-check no pudo consultar la base"
			warnings = append(warnings, "glsa-check: salida con error consultando la base de GLSAs")
		} else {
			info.Status = "ok"
			info.Affected = []string{}
		}
		return info, nil, warnings
	}
	info.Status = "ok"
	info.Affected = ids
	var items []GLSAItem
	for i, id := range ids {
		if i >= 20 {
			warnings = append(warnings, "glsa-check: más de 20 GLSAs afectadas; limito dumps a 20")
			break
		}
		it := GLSAItem{ID: id}
		dres, derr := guard.RunWithTimeout(ctx, runner, 5*time.Second, "glsa-check", "-d", id)
		if derr != nil || dres.TimedOut || dres.ExitCode != 0 {
			warnings = append(warnings, "glsa-check -d "+id+": dump falló; reporto GLSA sin CVEs")
		} else {
			out := string(dres.Stdout) + "\n" + string(dres.Stderr)
			it.CVEs = parseCVEs(out)
			it.Packages = parseAtoms(out)
			it.DumpOK = true
		}
		items = append(items, it)
	}
	return info, items, warnings
}

func parseGLSAIDs(out string) []string {
	seen := map[string]bool{}
	var ids []string
	for _, m := range glsaIDRe.FindAllStringSubmatch(out, -1) {
		if len(m) < 3 {
			continue
		}
		id := "GLSA-" + m[2]
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

func parseCVEs(out string) []string {
	seen := map[string]bool{}
	var cves []string
	for _, m := range cveRe.FindAllString(out, -1) {
		m = strings.ToUpper(m)
		if !seen[m] {
			seen[m] = true
			cves = append(cves, m)
		}
	}
	sort.Strings(cves)
	return cves
}

func parseAtoms(out string) []string {
	seen := map[string]bool{}
	var atoms []string
	for _, m := range pkgAtomRe.FindAllString(strings.ToLower(out), -1) {
		if !seen[m] {
			seen[m] = true
			atoms = append(atoms, m)
		}
	}
	sort.Strings(atoms)
	return atoms
}
