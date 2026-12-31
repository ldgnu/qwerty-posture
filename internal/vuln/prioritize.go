package vuln

import (
	"sort"
	"strings"

	"github.com/ldgnu/qwerty-posture/internal/feeds"
	"github.com/ldgnu/qwerty-posture/internal/model"
)

type IntelData struct {
	KEV           map[string]feeds.KEVEntry
	EPSS          map[string]feeds.EPSSEntry
	KEVAvailable  bool
	EPSSAvailable bool
}

func BuildIntelData(kev feeds.KEVFeed, epss feeds.EPSSFeed) IntelData {
	d := IntelData{
		KEV:           kev.Entries,
		EPSS:          epss.Scores,
		KEVAvailable:  kev.Info.Source != "missing" && kev.Info.Source != "",
		EPSSAvailable: epss.Info.Source != "missing" && epss.Info.Source != "",
	}
	if d.KEV == nil {
		d.KEV = map[string]feeds.KEVEntry{}
	}
	if d.EPSS == nil {
		d.EPSS = map[string]feeds.EPSSEntry{}
	}
	return d
}

// SeverityForCVE aplica la priorización KEV/EPSS; sin feeds usa base medium.
func SeverityForCVE(cve string, d IntelData) (string, model.IntelInfo) {
	cve = strings.ToUpper(strings.TrimSpace(cve))
	intel := model.IntelInfo{}
	k, inKEV := d.KEV[cve]
	if inKEV {
		intel.KEV = true
		intel.KEVDateAdded = k.DateAdded
		intel.Ransomware = strings.EqualFold(strings.TrimSpace(k.KnownRansomwareCampaignUse), "Known")
	}
	if e, ok := d.EPSS[cve]; ok {
		if e.HasScore {
			s := e.Score
			intel.EPSS = &s
		}
		if e.HasPercentile {
			p := e.Percentile
			intel.Percentile = &p
		}
	}
	switch {
	case inKEV:
		return "critical", intel
	case intel.EPSS != nil && *intel.EPSS >= 0.10:
		return "high", intel
	case intel.EPSS != nil && *intel.EPSS >= 0.01:
		return "medium", intel
	case intel.EPSS != nil:
		return "low", intel
	case d.EPSSAvailable:
		// Feed disponible pero sin fila para este CVE: se considera sin EPSS => low.
		return "low", intel
	default:
		// Sin feeds: base medium, no se inventa high.
		return "medium", intel
	}
}

func intelEvidence(intel model.IntelInfo) map[string]any {
	ev := map[string]any{"kev": intel.KEV}
	if intel.KEV {
		ev["kev_date_added"] = intel.KEVDateAdded
		ev["ransomware"] = intel.Ransomware
	} else {
		ev["ransomware"] = false
	}
	if intel.EPSS != nil {
		ev["epss"] = *intel.EPSS
	}
	if intel.Percentile != nil {
		ev["percentile"] = *intel.Percentile
	}
	return ev
}

// SortPhase2Findings ordena KEV primero, luego EPSS desc, severidad, subject.
func SortPhase2Findings(findings []model.Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		ka := evidenceBool(a.Evidence, "kev")
		kb := evidenceBool(b.Evidence, "kev")
		if ka != kb {
			return ka
		}
		ea := evidenceFloat(a.Evidence, "epss")
		eb := evidenceFloat(b.Evidence, "epss")
		if ea != eb {
			return ea > eb
		}
		ra, rb := model.SeverityRank(a.Severity), model.SeverityRank(b.Severity)
		if ra != rb {
			return ra > rb
		}
		return a.Subject < b.Subject
	})
}

func evidenceBool(ev map[string]any, key string) bool {
	if ev == nil {
		return false
	}
	v, ok := ev[key]
	if !ok {
		return false
	}
	b, _ := v.(bool)
	return b
}

func evidenceFloat(ev map[string]any, key string) float64 {
	if ev == nil {
		return 0
	}
	v, ok := ev[key]
	if !ok {
		return 0
	}
	switch x := v.(type) {
	case float64:
		return x
	case float32:
		return float64(x)
	}
	return 0
}
