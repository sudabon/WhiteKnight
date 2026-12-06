package report

import (
	"strings"
	"testing"
)

func TestCVSSBaseScore(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		m      CVSSBaseMetrics
		want   float64
		vector string
	}{
		{
			name:   "bola_pr_low",
			m:      CVSSBaseMetrics{AV: "N", AC: "L", PR: "L", UI: "N", S: "U", C: "H", I: "N", A: "N"},
			want:   6.5,
			vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		},
		{
			name:   "bola_pr_none",
			m:      CVSSBaseMetrics{AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "H", I: "N", A: "N"},
			want:   7.5,
			vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		},
		{
			name:   "sqli_pr_none",
			m:      CVSSBaseMetrics{AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "H", I: "H", A: "H"},
			want:   9.8,
			vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		},
		{
			name:   "sqli_pr_low",
			m:      CVSSBaseMetrics{AV: "N", AC: "L", PR: "L", UI: "N", S: "U", C: "H", I: "H", A: "H"},
			want:   8.8,
			vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
		},
		{
			name:   "no_impact",
			m:      CVSSBaseMetrics{AV: "N", AC: "L", PR: "N", UI: "N", S: "U", C: "N", I: "N", A: "N"},
			want:   0.0,
			vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := CVSSBaseScore(tc.m)
			if err != nil {
				t.Fatalf("CVSSBaseScore() error = %v", err)
			}
			if got != tc.want {
				t.Errorf("CVSSBaseScore() = %v, want %v", got, tc.want)
			}
			if v := tc.m.Vector(); v != tc.vector {
				t.Errorf("Vector() = %q, want %q", v, tc.vector)
			}
		})
	}

	t.Run("roundup", func(t *testing.T) {
		t.Parallel()
		roundupCases := []struct {
			in   float64
			want float64
		}{
			{4.0, 4.0},
			{4.000002, 4.0}, // CVSS v3.1 Appendix A: round(400000.2) == 400000 -> 4.0
			{4.00002, 4.1},  // CVSS v3.1 Appendix A: round(400002) % 10000 != 0 -> 4.1
			{4.02, 4.1},
		}
		for _, tc := range roundupCases {
			if got := Roundup(tc.in); got != tc.want {
				t.Errorf("Roundup(%v) = %v, want %v", tc.in, got, tc.want)
			}
		}
	})
}

func TestSeverityFromEvidence(t *testing.T) {
	t.Parallel()

	t.Run("bola_authenticated_only", func(t *testing.T) {
		t.Parallel()
		sev := ComputeSeverity(VerdictVulnerable, "bola", "high", []Exchange{
			{Seq: 1, AuthContext: "anonymous", Response: &HTTPResponse{Status: 401}},
			{Seq: 2, AuthContext: "userA", Response: &HTTPResponse{Status: 200}},
		})
		if sev.Basis != SeverityBasisCVSSGuideline {
			t.Fatalf("basis = %q, want %q", sev.Basis, SeverityBasisCVSSGuideline)
		}
		if sev.CVSS == nil {
			t.Fatal("cvss is nil")
		}
		if sev.CVSS.Vector != "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N" {
			t.Errorf("vector = %q", sev.CVSS.Vector)
		}
		if sev.CVSS.BaseScore != 6.5 {
			t.Errorf("base_score = %v, want 6.5", sev.CVSS.BaseScore)
		}
		if sev.Rating != RatingMedium {
			t.Errorf("rating = %q, want %q", sev.Rating, RatingMedium)
		}
		if !strings.Contains(sev.Note, "目安") {
			t.Errorf("note %q should mention 目安", sev.Note)
		}
	})

	t.Run("sqli_anonymous_200", func(t *testing.T) {
		t.Parallel()
		sev := ComputeSeverity(VerdictVulnerable, "injection_sqli", "high", []Exchange{
			{Seq: 1, AuthContext: "anonymous", Response: &HTTPResponse{Status: 200}},
		})
		if sev.CVSS == nil {
			t.Fatal("cvss is nil")
		}
		if sev.CVSS.Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
			t.Errorf("vector = %q", sev.CVSS.Vector)
		}
		if sev.CVSS.BaseScore != 9.8 {
			t.Errorf("base_score = %v, want 9.8", sev.CVSS.BaseScore)
		}
		if sev.Rating != RatingCritical {
			t.Errorf("rating = %q, want %q", sev.Rating, RatingCritical)
		}
	})

	t.Run("sqli_authenticated_only", func(t *testing.T) {
		t.Parallel()
		sev := ComputeSeverity(VerdictVulnerable, "injection_sqli", "high", []Exchange{
			{Seq: 1, AuthContext: "userA", Response: &HTTPResponse{Status: 200}},
		})
		if sev.CVSS == nil {
			t.Fatal("cvss is nil")
		}
		if sev.CVSS.Vector != "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H" {
			t.Errorf("vector = %q", sev.CVSS.Vector)
		}
		if sev.CVSS.BaseScore != 8.8 {
			t.Errorf("base_score = %v, want 8.8", sev.CVSS.BaseScore)
		}
		if sev.Rating != RatingHigh {
			t.Errorf("rating = %q, want %q", sev.Rating, RatingHigh)
		}
	})

	t.Run("unknown_class_uses_tentative", func(t *testing.T) {
		t.Parallel()
		sev := ComputeSeverity(VerdictVulnerable, "ssrf", "high", []Exchange{
			{Seq: 1, AuthContext: "anonymous", Response: &HTTPResponse{Status: 200}},
		})
		if sev.CVSS != nil {
			t.Errorf("cvss = %+v, want nil", sev.CVSS)
		}
		if sev.Basis != SeverityBasisTentative {
			t.Errorf("basis = %q, want %q", sev.Basis, SeverityBasisTentative)
		}
		if sev.Rating != RatingHigh {
			t.Errorf("rating = %q, want %q", sev.Rating, RatingHigh)
		}
	})

	t.Run("inconclusive_uses_tentative", func(t *testing.T) {
		t.Parallel()
		sev := ComputeSeverity(VerdictInconclusive, "bola", "medium", []Exchange{
			{Seq: 1, AuthContext: "anonymous", Response: &HTTPResponse{Status: 200}},
		})
		if sev.CVSS != nil {
			t.Errorf("cvss = %+v, want nil", sev.CVSS)
		}
		if sev.Basis != SeverityBasisTentative {
			t.Errorf("basis = %q, want %q", sev.Basis, SeverityBasisTentative)
		}
		if sev.Rating != RatingMedium {
			t.Errorf("rating = %q, want %q", sev.Rating, RatingMedium)
		}
	})
}
