package llm_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/llm"
)

func mustPricing(t *testing.T, yaml string) llm.Pricing {
	t.Helper()
	p, err := llm.ParsePricing([]byte(yaml))
	if err != nil {
		t.Fatalf("ParsePricing: %v", err)
	}
	return p
}

func summary(byStage map[llm.Stage][2]int64) llm.UsageSummary {
	var s llm.UsageSummary
	for _, stage := range llm.Stages() {
		c := llm.UsageCounts{InputTokens: byStage[stage][0], OutputTokens: byStage[stage][1]}
		s.ByStage = append(s.ByStage, llm.StageUsage{Stage: stage, UsageCounts: c})
		s.Totals.InputTokens += c.InputTokens
		s.Totals.OutputTokens += c.OutputTokens
	}
	return s
}

const commercialA = `
pricing:
  - name: commercial-a
    currency: USD
    input_per_1m: "3.00"
    output_per_1m: "15.00"
`

func TestForecast(t *testing.T) {
	pricing := mustPricing(t, commercialA)

	t.Run("spec example", func(t *testing.T) {
		got := llm.Forecast(pricing, summary(map[llm.Stage][2]int64{llm.StageInvestigating: {1_000_000, 500_000}}))
		if len(got) != 1 {
			t.Fatalf("forecasts = %+v", got)
		}
		f := got[0]
		if f.Pricing != "commercial-a" || f.Currency != "USD" || f.InputPer1M != "3.00" || f.OutputPer1M != "15.00" || f.Total != "10.500000" {
			t.Errorf("forecast = %+v", f)
		}
		if f.ByStage != (llm.StageCosts{Investigating: "10.500000", Verifying: "0.000000", Reporting: "0.000000"}) {
			t.Errorf("by stage = %+v", f.ByStage)
		}
	})

	t.Run("per stage", func(t *testing.T) {
		got := llm.Forecast(pricing, summary(map[llm.Stage][2]int64{
			llm.StageInvestigating: {300, 60},
			llm.StageReporting:     {50, 10},
		}))[0]
		if got.Total != "0.002100" || got.ByStage != (llm.StageCosts{Investigating: "0.001800", Verifying: "0.000000", Reporting: "0.000300"}) {
			t.Errorf("forecast = %+v", got)
		}
		raw, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		want := `{"pricing":"commercial-a","currency":"USD","input_per_1m":3.00,"output_per_1m":15.00,"total":0.002100,` +
			`"by_stage":{"investigating":0.001800,"verifying":0.000000,"reporting":0.000300}}`
		if string(raw) != want {
			t.Errorf("JSON =\n%s\nwant\n%s", raw, want)
		}
	})

	t.Run("rounding at the sixth decimal", func(t *testing.T) {
		p := mustPricing(t, `
pricing:
  - {name: half, currency: USD, input_per_1m: "0.5", output_per_1m: "0"}
  - {name: below-half, currency: USD, input_per_1m: "0.4", output_per_1m: "0"}
  - {name: one-and-half, currency: USD, input_per_1m: "1.5", output_per_1m: "0"}
  - {name: exact-small, currency: EUR, input_per_1m: "0.000001", output_per_1m: "0.000001"}
`)
		got := llm.Forecast(p, summary(map[llm.Stage][2]int64{llm.StageVerifying: {1, 0}}))
		want := []string{"0.000001", "0.000000", "0.000002", "0.000000"}
		for i, f := range got {
			if string(f.Total) != want[i] {
				t.Errorf("%s total = %s, want %s", f.Pricing, f.Total, want[i])
			}
		}
	})

	t.Run("no usage costs zero", func(t *testing.T) {
		got := llm.Forecast(pricing, summary(nil))[0]
		if got.Total != "0.000000" {
			t.Errorf("total = %s", got.Total)
		}
	})

	t.Run("empty pricing table", func(t *testing.T) {
		got := llm.Forecast(llm.Pricing{}, summary(map[llm.Stage][2]int64{llm.StageReporting: {10, 10}}))
		if got == nil || len(got) != 0 {
			t.Fatalf("forecasts = %#v, want empty non-nil slice", got)
		}
		raw, _ := json.Marshal(got)
		if strings.TrimSpace(string(raw)) != "[]" {
			t.Errorf("JSON = %s, want []", raw)
		}
	})
}
