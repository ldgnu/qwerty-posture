package vuln

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ldgnu/qwerty-posture/internal/env"
	"github.com/ldgnu/qwerty-posture/internal/feeds"
	"github.com/ldgnu/qwerty-posture/internal/guard"
	"github.com/ldgnu/qwerty-posture/internal/model"
)

type Options struct {
	OS            env.OSRelease
	Distro        env.Distro
	KernelRelease string
	Runner        guard.Runner
	CacheDir      string
	NoNetwork     bool
	Feeds         *feeds.Manager
	Now           func() time.Time
	UseVulnFox    bool
}

type Result struct {
	Phase2      model.Phase2
	Findings    []model.Finding
	Warnings    []string
	AptPackages []model.UpdatePackage
	GLSAs       []string
	Skipped     []model.Skipped
}

func Run(ctx context.Context, opts Options) Result {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	res := Result{}
	res.Phase2 = model.Phase2{
		GLSA:     model.GLSAInfo{Status: "skipped", Affected: []string{}, Reason: "not_gentoo"},
		Debsecan: model.DebsecanInfo{Status: "skipped", Reason: "not_debian"},
		Kernel:   model.KernelInfo{Release: opts.KernelRelease, LocalSource: "none", CVEs: []string{}},
		Intel:    map[string]model.IntelInfo{},
	}
	addedWarn := func(ws ...string) {
		for _, w := range ws {
			if w != "" {
				res.Warnings = append(res.Warnings, w)
			}
		}
	}
	addSkipped := func(probe, reason, note string) {
		res.Skipped = append(res.Skipped, model.Skipped{Probe: probe, Reason: reason, Note: note})
	}

	// 1) Fuentes locales según distro.
	var glsaItems []GLSAItem
	var debsecanEntries []DebsecanEntry
	var aptPkgs []APTPackage
	debsecanOK := false
	aptFallback := false
	kernelLocalCVEs := []string{}
	kernelLocalSource := "none"
	kernelGLSA := map[string]bool{}

	switch opts.Distro {
	case env.DistroGentoo:
		info, items, warns := CheckGLSA(ctx, opts.Runner)
		res.Phase2.GLSA = info
		res.GLSAs = info.Affected
		glsaItems = items
		addedWarn(warns...)
		for _, it := range items {
			kernelPkg := false
			for _, p := range it.Packages {
				pl := strings.ToLower(p)
				if strings.HasPrefix(pl, "sys-kernel/") || strings.Contains(pl, "kernel") {
					kernelPkg = true
					break
				}
			}
			if kernelPkg {
				kernelGLSA[it.ID] = true
				kernelLocalCVEs = append(kernelLocalCVEs, it.CVEs...)
			}
		}
		if len(kernelLocalCVEs) > 0 {
			kernelLocalSource = "glsa"
		}
		if info.Status == "skipped" && info.Reason == "not_found" {
			addSkipped("vuln.glsa", "not_found", "glsa-check")
		}

	case env.DistroDebian, env.DistroUbuntu:
		res.Phase2.GLSA = model.GLSAInfo{Status: "skipped", Affected: []string{}, Reason: "not_gentoo"}
		var aptWarns []string
		var aptOK bool
		aptPkgs, aptWarns, aptOK = RunApt(ctx, opts.Runner)
		addedWarn(aptWarns...)
		suite, suiteErr := SuiteFor(opts.OS)
		if suiteErr != nil {
			addedWarn("debsecan: " + suiteErr.Error() + "; uso fallback apt")
			res.Phase2.Debsecan = model.DebsecanInfo{Status: "skipped", Reason: "suite_unknown"}
			aptFallback = true
		} else {
			hasDebsecan := false
			if opts.Runner != nil {
				if _, err := opts.Runner.LookPath("debsecan"); err == nil {
					hasDebsecan = true
				}
			}
			if hasDebsecan {
				entries, info, warns, ok := RunDebsecan(ctx, opts.Runner, opts.CacheDir, suite, opts.NoNetwork, now)
				res.Phase2.Debsecan = info
				addedWarn(warns...)
				if ok {
					debsecanEntries = entries
					debsecanOK = true
				} else {
					aptFallback = true
				}
			} else {
				res.Phase2.Debsecan = model.DebsecanInfo{Status: "skipped", Reason: "not_found", Suite: suite}
				addedWarn("debsecan no disponible; uso fallback apt")
				aptFallback = true
			}
			if !debsecanOK {
				aptFallback = true
				if res.Phase2.Debsecan.Status == "ok" {
					res.Phase2.Debsecan.Status = "skipped"
				}
				if res.Phase2.Debsecan.Reason == "" {
					res.Phase2.Debsecan.Reason = "apt_fallback"
				}
				if aptOK {
					res.Phase2.Debsecan.Source = "apt"
				}
			}
		}
		for _, e := range debsecanEntries {
			if !strings.HasPrefix(e.ID, "CVE-") {
				continue
			}
			for _, p := range e.Packages {
				pl := strings.ToLower(p)
				if strings.HasPrefix(pl, "linux-image") || strings.HasPrefix(pl, "linux-headers") {
					kernelLocalCVEs = append(kernelLocalCVEs, e.ID)
					kernelLocalSource = "debsecan"
					break
				}
			}
		}
		if aptFallback && !debsecanOK {
			addSkipped("vuln.debsecan", res.Phase2.Debsecan.Reason, suite)
		}

	default:
		addedWarn("distro no soportada; fase 2 con cobertura skipped")
		res.Phase2.GLSA = model.GLSAInfo{Status: "skipped", Affected: []string{}, Reason: "unsupported_distro"}
		res.Phase2.Debsecan = model.DebsecanInfo{Status: "skipped", Reason: "unsupported_distro"}
		addSkipped("vuln.distro", "unsupported", opts.OS.ID)
		res.Phase2.Kernel, _ = BuildKernelInfo(opts.KernelRelease, "none", nil, nil)
		res.Phase2.Feeds = model.FeedsStatus{
			KEV:  model.FeedStatus{Source: "missing", Warnings: []string{"distro no soportada"}},
			EPSS: model.FeedStatus{Source: "missing", Warnings: []string{"distro no soportada"}},
		}
		return res
	}

	// 2) Feeds KEV/EPSS y priorización.
	manager := opts.Feeds
	if manager == nil {
		manager = feeds.NewManager(opts.CacheDir, nowFn, opts.NoNetwork, "0.1.0")
	}
	needed := map[string]bool{}
	cveInfos := map[string]*CVEInfo{}
	for _, it := range glsaItems {
		for _, c := range it.CVEs {
			needed[c] = true
			if cveInfos[c] == nil {
				cveInfos[c] = &CVEInfo{ID: c}
			}
			cveInfos[c].GLSAs = appendUnique(cveInfos[c].GLSAs, it.ID)
		}
	}
	for _, e := range debsecanEntries {
		if strings.HasPrefix(e.ID, "CVE-") {
			needed[e.ID] = true
			if cveInfos[e.ID] == nil {
				cveInfos[e.ID] = &CVEInfo{ID: e.ID}
			}
			for _, p := range e.Packages {
				cveInfos[e.ID].Packages = appendUnique(cveInfos[e.ID].Packages, p)
			}
		}
	}
	kevFeed := manager.GetKEV(ctx)
	epssFeed := manager.GetEPSS(ctx, needed)
	addedWarn(kevFeed.Info.Warnings...)
	addedWarn(epssFeed.Info.Warnings...)
	res.Phase2.Feeds = model.FeedsStatus{
		KEV:  feedStatus(kevFeed.Info, false),
		EPSS: feedStatus(epssFeed.Info, true),
	}
	if kevFeed.Info.Source == "missing" && epssFeed.Info.Source == "missing" {
		addedWarn("feeds: priorización degradada sin KEV/EPSS")
	}
	intelData := BuildIntelData(kevFeed, epssFeed)
	intelMap := map[string]model.IntelInfo{}
	for cve := range needed {
		sev, intel := SeverityForCVE(cve, intelData)
		_ = sev
		if intel.KEV || intel.EPSS != nil || intel.Percentile != nil {
			intelMap[cve] = intel
		}
	}
	res.Phase2.Intel = intelMap

	// 3) Kernel (contexto KEV, sin inventar afectación).
	kernelInfo, kwarns := BuildKernelInfo(opts.KernelRelease, kernelLocalSource, kernelLocalCVEs, kevFeed.Doc)
	res.Phase2.Kernel = kernelInfo
	addedWarn(kwarns...)
	kernelSet := map[string]bool{}
	for _, c := range kernelInfo.CVEs {
		kernelSet[c] = true
	}

	// 4) Findings de fase 2.
	nowStr := now.Format(time.RFC3339)
	var findings []model.Finding

	// GLSA: un finding por GLSA.
	for _, it := range glsaItems {
		anyKEV := false
		anyRansom := false
		maxEPSS := 0.0
		hasEPSS := false
		intelSub := map[string]model.IntelInfo{}
		for _, c := range it.CVEs {
			intel := intelMap[c]
			if intel.KEV {
				anyKEV = true
				if intel.Ransomware {
					anyRansom = true
				}
			}
			if intel.EPSS != nil {
				if *intel.EPSS > maxEPSS {
					maxEPSS = *intel.EPSS
				}
				hasEPSS = true
			}
			if intel.KEV || intel.EPSS != nil {
				intelSub[c] = intel
			}
		}
		sev := "medium"
		if anyKEV {
			sev = "high"
		}
		ev := map[string]any{
			"check":    "vuln.glsa",
			"glsa":     it.ID,
			"cves":     it.CVEs,
			"packages": it.Packages,
			"kev":      anyKEV,
		}
		if anyRansom {
			ev["ransomware"] = true
		}
		if hasEPSS {
			ev["epss"] = maxEPSS
		}
		if len(intelSub) > 0 {
			ev["intel"] = intelSub
		}
		if kernelGLSA[it.ID] {
			ev["kernel_affected"] = true
		}
		detail := fmt.Sprintf("GLSA %s afecta al sistema", it.ID)
		if len(it.CVEs) > 0 {
			detail += " (" + strings.Join(it.CVEs, ", ") + ")"
		}
		detail += "."
		findings = append(findings, model.Finding{
			ID:             "p2.vuln.glsa.affected:" + it.ID,
			Phase:          2,
			Category:       "vulnerability",
			Severity:       sev,
			Title:          "GLSA afecta paquetes instalados",
			Subject:        it.ID,
			Detail:         detail,
			Evidence:       ev,
			Fingerprint:    model.Fingerprint("phase2", "glsa", it.ID),
			Recommendation: "Actualizar los paquetes afectados y aplicar la GLSA (por ejemplo `sudo glsa-check --fix " + it.ID + "`, manual).",
			CreatedAt:      nowStr,
		})
	}

	// debsecan: un finding por CVE/ID con paquetes.
	for _, e := range debsecanEntries {
		sev := "medium"
		intel := model.IntelInfo{}
		if strings.HasPrefix(e.ID, "CVE-") {
			sev, intel = SeverityForCVE(e.ID, intelData)
		}
		ev := map[string]any{
			"check":    "vuln.debsecan",
			"source":   "debsecan",
			"packages": e.Packages,
		}
		for k, v := range intelEvidence(intel) {
			ev[k] = v
		}
		if len(e.Packages) > 0 {
			ev["glsa"] = []string{}
		}
		if kernelSet[e.ID] {
			ev["kernel_affected"] = true
		}
		findings = append(findings, model.Finding{
			ID:             "p2.vuln.debsecan.vulnerable:" + e.ID,
			Phase:          2,
			Category:       "vulnerability",
			Severity:       sev,
			Title:          "Vulnerabilidad reportada por debsecan",
			Subject:        e.ID,
			Detail:         fmt.Sprintf("%s afecta a: %s.", e.ID, strings.Join(e.Packages, ", ")),
			Evidence:       ev,
			Fingerprint:    model.Fingerprint("phase2", "cve", e.ID),
			Recommendation: "Actualizar los paquetes afectados (plan de actualización en fase 3; manual).",
			CreatedAt:      nowStr,
		})
	}

	// Fallback apt de seguridad.
	if aptFallback && !debsecanOK {
		for _, p := range aptPkgs {
			if !p.Security {
				continue
			}
			findings = append(findings, model.Finding{
				ID:             "p2.vuln.apt.security:" + p.Name,
				Phase:          2,
				Category:       "vulnerability",
				Severity:       "medium",
				Title:          "Actualización de seguridad disponible (apt)",
				Subject:        p.Name,
				Detail:         fmt.Sprintf("%s tiene una actualización de seguridad %s → %s en %s.", p.Name, p.OldVersion, p.NewVersion, p.Suite),
				Evidence: map[string]any{
					"check":    "vuln.apt",
					"suite":    p.Suite,
					"oldver":   p.OldVersion,
					"newver":   p.NewVersion,
					"security": true,
				},
				Fingerprint:    model.Fingerprint("phase2", "apt-security", p.Name, p.NewVersion),
				Recommendation: "Aplicar la actualización de seguridad con el plan de fase 3 (manual).",
				CreatedAt:      nowStr,
			})
		}
	}

	// VulnFox opcional (no bloqueante).
	if opts.UseVulnFox && opts.Runner != nil {
		vf := &VulnFox{Runner: opts.Runner}
		if vf.Available() {
			cves := make([]string, 0, len(needed))
			for c := range needed {
				cves = append(cves, c)
			}
			sort.Strings(cves)
			enriched, err := vf.Enrich(ctx, cves)
			if err != nil {
				addedWarn("vulnfox: no disponible (sigo sin enriquecer)")
			} else {
				for i := range findings {
					if ci, ok := enriched[findings[i].Subject]; ok {
						findings[i].Evidence["vulnfox"] = ci
					}
				}
			}
		}
	}

	SortPhase2Findings(findings)
	if findings == nil {
		findings = []model.Finding{}
	}
	res.Findings = findings

	// Paquetes para fase 3.
	for _, p := range aptPkgs {
		res.AptPackages = append(res.AptPackages, model.UpdatePackage{
			Name:      p.Name,
			Current:   p.OldVersion,
			Available: p.NewVersion,
			Security:  p.Security,
		})
	}
	sort.SliceStable(res.AptPackages, func(i, j int) bool {
		if res.AptPackages[i].Name != res.AptPackages[j].Name {
			return res.AptPackages[i].Name < res.AptPackages[j].Name
		}
		return res.AptPackages[i].Available < res.AptPackages[j].Available
	})
	return res
}

type CVEInfo struct {
	ID       string
	Packages []string
	GLSAs    []string
}

func appendUnique(dst []string, v string) []string {
	for _, x := range dst {
		if x == v {
			return dst
		}
	}
	return append(dst, v)
}

func feedStatus(info feeds.FeedInfo, epss bool) model.FeedStatus {
	st := model.FeedStatus{
		Source:    info.Source,
		AgeHours:  info.AgeHours,
		Stale:     info.Stale,
		FetchedAt: info.FetchedAt,
		Warnings:  info.Warnings,
	}
	if epss {
		st.ScoreDate = info.ScoreDate
	} else {
		st.FeedDate = info.FeedDate
	}
	return st
}
