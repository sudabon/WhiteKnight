package report

import (
	"fmt"
	"math"
	"strings"

	"github.com/sudabon/whiteknight/internal/model"
)

const (
	cvssVersion31 = "3.1"

	severityNoteCVSSGuideline = "クラス別テンプレートに基づく CVSS v3.1 基本評価の目安であり、対象環境に固有の評価ではありません。"
	severityNoteTentative     = "クラス別 CVSS テンプレートが未定義のため候補の暫定重大度を使用しています（目安であり対象環境に固有の評価ではありません）。"
	severityNoteInconclusive  = "判定保留のため候補の暫定重大度を使用しています（CVSS 評価ではなく目安です）。"
)

// CVSSBaseMetrics holds the 8 CVSS v3.1 base metric values.
type CVSSBaseMetrics struct {
	AV string // N, A, L, P
	AC string // L, H
	PR string // N, L, H
	UI string // N, R
	S  string // U, C
	C  string // N, L, H
	I  string // N, L, H
	A  string // N, L, H
}

// Vector formats the CVSS v3.1 base vector string.
func (m CVSSBaseMetrics) Vector() string {
	return fmt.Sprintf("CVSS:3.1/AV:%s/AC:%s/PR:%s/UI:%s/S:%s/C:%s/I:%s/A:%s",
		m.AV, m.AC, m.PR, m.UI, m.S, m.C, m.I, m.A)
}

var classCVSSTemplates = map[string]CVSSBaseMetrics{
	string(model.ClassBOLA): {
		AV: "N", AC: "L", UI: "N", S: "U", C: "H", I: "N", A: "N",
	},
	string(model.ClassInjection): {
		AV: "N", AC: "L", UI: "N", S: "U", C: "H", I: "H", A: "H",
	},
}

// Roundup implements CVSS v3.1 Specification Appendix A using integer arithmetic
// to avoid IEEE-754 representation drift.
func Roundup(x float64) float64 {
	intInput := int64(math.Round(x * 100000))
	if intInput%10000 == 0 {
		return float64(intInput) / 100000.0
	}
	return float64(intInput/10000+1) / 10.0
}

// CVSSBaseScore computes the CVSS v3.1 Base Score for metrics.
func CVSSBaseScore(m CVSSBaseMetrics) (float64, error) {
	av, ok := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m.AV]
	if !ok {
		return 0, fmt.Errorf("cvss: invalid AV %q", m.AV)
	}
	ac, ok := map[string]float64{"L": 0.77, "H": 0.44}[m.AC]
	if !ok {
		return 0, fmt.Errorf("cvss: invalid AC %q", m.AC)
	}
	var prTable map[string]float64
	switch m.S {
	case "U":
		prTable = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	case "C":
		prTable = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}
	default:
		return 0, fmt.Errorf("cvss: invalid S %q", m.S)
	}
	pr, ok := prTable[m.PR]
	if !ok {
		return 0, fmt.Errorf("cvss: invalid PR %q", m.PR)
	}
	ui, ok := map[string]float64{"N": 0.85, "R": 0.62}[m.UI]
	if !ok {
		return 0, fmt.Errorf("cvss: invalid UI %q", m.UI)
	}
	cia := map[string]float64{"N": 0.0, "L": 0.22, "H": 0.56}
	c, ok := cia[m.C]
	if !ok {
		return 0, fmt.Errorf("cvss: invalid C %q", m.C)
	}
	i, ok := cia[m.I]
	if !ok {
		return 0, fmt.Errorf("cvss: invalid I %q", m.I)
	}
	a, ok := cia[m.A]
	if !ok {
		return 0, fmt.Errorf("cvss: invalid A %q", m.A)
	}

	iss := 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
	var impact float64
	if m.S == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0.0, nil
	}

	exploitability := 8.22 * av * ac * pr * ui
	var raw float64
	if m.S == "U" {
		raw = math.Min(impact+exploitability, 10.0)
	} else {
		raw = math.Min(1.08*(impact+exploitability), 10.0)
	}
	return Roundup(raw), nil
}

// CVSSQualitativeRating maps a CVSS v3.1 score to its qualitative rating.
func CVSSQualitativeRating(score float64) string {
	switch {
	case score <= 0.0:
		return RatingNone
	case score < 4.0:
		return RatingLow
	case score < 7.0:
		return RatingMedium
	case score < 9.0:
		return RatingHigh
	default:
		return RatingCritical
	}
}

// MapTentativeRating maps a candidate tentative severity to a report rating enum.
func MapTentativeRating(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case RatingCritical:
		return RatingCritical
	case RatingHigh:
		return RatingHigh
	case RatingMedium:
		return RatingMedium
	case RatingLow:
		return RatingLow
	default:
		return RatingNone
	}
}

// ComputeSeverity computes the report Severity for a finding using the class
// CVSS v3.1 guideline template and evidence-derived PR, or falls back to
// tentative severity for inconclusive findings and classes without a template.
func ComputeSeverity(verdict, class, tentative string, exchanges []Exchange) Severity {
	if verdict != VerdictVulnerable {
		return Severity{
			Rating: MapTentativeRating(tentative),
			Basis:  SeverityBasisTentative,
			CVSS:   nil,
			Note:   severityNoteInconclusive,
		}
	}

	tmpl, ok := classCVSSTemplates[class]
	if !ok {
		return Severity{
			Rating: MapTentativeRating(tentative),
			Basis:  SeverityBasisTentative,
			CVSS:   nil,
			Note:   severityNoteTentative,
		}
	}

	tmpl.PR = "L"
	for _, ex := range exchanges {
		if ex.AuthContext == "anonymous" && ex.Response != nil && ex.Response.Status >= 200 && ex.Response.Status <= 299 {
			tmpl.PR = "N"
			break
		}
	}

	score, err := CVSSBaseScore(tmpl)
	if err != nil {
		// Built-in templates are static and always valid.
		return Severity{
			Rating: MapTentativeRating(tentative),
			Basis:  SeverityBasisTentative,
			CVSS:   nil,
			Note:   severityNoteTentative,
		}
	}

	return Severity{
		Rating: CVSSQualitativeRating(score),
		Basis:  SeverityBasisCVSSGuideline,
		CVSS: &CVSS{
			Version:   cvssVersion31,
			Vector:    tmpl.Vector(),
			BaseScore: score,
		},
		Note: severityNoteCVSSGuideline,
	}
}
