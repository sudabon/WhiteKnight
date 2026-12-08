//go:build e2e

package e2e

import (
	"fmt"
	"math/big"
	"testing"
)

var oneMillion = big.NewRat(1_000_000, 1)

// expectedCost computes (inputTokens * inputPer1M + outputTokens * outputPer1M) / 1,000,000
// using exact rational arithmetic and formats to 6 decimal places (matching internal/llm/forecast.go).
func expectedCost(inputTokens, outputTokens int64, inputPer1M, outputPer1M string) (string, error) {
	inRate, ok := new(big.Rat).SetString(inputPer1M)
	if !ok {
		return "", fmt.Errorf("invalid input_per_1m rate %q", inputPer1M)
	}
	outRate, ok := new(big.Rat).SetString(outputPer1M)
	if !ok {
		return "", fmt.Errorf("invalid output_per_1m rate %q", outputPer1M)
	}
	inPart := new(big.Rat).Mul(new(big.Rat).SetInt64(inputTokens), inRate)
	outPart := new(big.Rat).Mul(new(big.Rat).SetInt64(outputTokens), outRate)
	total := new(big.Rat).Add(inPart, outPart)
	total.Quo(total, oneMillion)
	return total.FloatString(6), nil
}

func TestExpectedCost(t *testing.T) {
	got, err := expectedCost(350, 70, "3.00", "15.00")
	if err != nil {
		t.Fatalf("expectedCost: %v", err)
	}
	if got != "0.002100" {
		t.Fatalf("expectedCost(350, 70, 3.00, 15.00) = %q, want 0.002100", got)
	}

	gotZero, err := expectedCost(0, 0, "3.00", "15.00")
	if err != nil {
		t.Fatalf("expectedCost zero: %v", err)
	}
	if gotZero != "0.000000" {
		t.Fatalf("expectedCost zero = %q, want 0.000000", gotZero)
	}
}
