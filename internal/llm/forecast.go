package llm

import (
	"encoding/json"
	"math/big"
)

const costDecimals = 6

var tokensPerUnit = big.NewRat(1_000_000, 1)

// StageCosts are forecast costs per stage, in reporting order.
type StageCosts struct {
	Investigating json.Number `json:"investigating"`
	Verifying     json.Number `json:"verifying"`
	Reporting     json.Number `json:"reporting"`
}

// CostForecast is what the recorded tokens would cost at one pricing entry.
type CostForecast struct {
	Pricing     string      `json:"pricing"`
	Currency    string      `json:"currency"`
	InputPer1M  json.Number `json:"input_per_1m"`
	OutputPer1M json.Number `json:"output_per_1m"`
	Total       json.Number `json:"total"`
	ByStage     StageCosts  `json:"by_stage"`
}

// Forecast prices the summary with every pricing entry: input tokens / 1e6 ×
// input price + output tokens / 1e6 × output price, computed exactly and
// rounded half away from zero to 6 decimals. An empty table yields an empty,
// non-nil slice.
func Forecast(p Pricing, s UsageSummary) []CostForecast {
	out := make([]CostForecast, 0, len(p.Entries))
	for _, e := range p.Entries {
		f := CostForecast{
			Pricing:     e.Name,
			Currency:    e.Currency,
			InputPer1M:  json.Number(e.InputPer1M.String()),
			OutputPer1M: json.Number(e.OutputPer1M.String()),
			Total:       cost(e, s.Totals),
			ByStage: StageCosts{
				Investigating: json.Number(zeroCost()),
				Verifying:     json.Number(zeroCost()),
				Reporting:     json.Number(zeroCost()),
			},
		}
		for _, st := range s.ByStage {
			c := cost(e, st.UsageCounts)
			switch st.Stage {
			case StageInvestigating:
				f.ByStage.Investigating = c
			case StageVerifying:
				f.ByStage.Verifying = c
			case StageReporting:
				f.ByStage.Reporting = c
			}
		}
		out = append(out, f)
	}
	return out
}

func cost(e PriceEntry, c UsageCounts) json.Number {
	in := new(big.Rat).Mul(new(big.Rat).SetInt64(c.InputTokens), e.InputPer1M.Rat())
	out := new(big.Rat).Mul(new(big.Rat).SetInt64(c.OutputTokens), e.OutputPer1M.Rat())
	total := new(big.Rat).Add(in, out)
	total.Quo(total, tokensPerUnit)
	return json.Number(total.FloatString(costDecimals))
}

func zeroCost() string {
	return new(big.Rat).FloatString(costDecimals)
}
