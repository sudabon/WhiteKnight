package config

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"
)

// Report holds the evidence and LLM limits for report generation.
type Report struct {
	MaxBodyBytes       int
	LLMBudget          time.Duration
	LLMMaxOutputTokens int
}

func loadReport(get func(string) string) (Report, error) {
	var errs []error
	readInt := func(name string, fallback, minValue, maxValue int) int {
		raw := get(name)
		if raw == "" {
			return fallback
		}
		value, err := strconv.Atoi(raw)
		if err != nil || value < minValue || value > maxValue {
			errs = append(errs, fmt.Errorf("%s must be an integer between %d and %d", name, minValue, maxValue))
			return fallback
		}
		return value
	}
	cfg := Report{
		MaxBodyBytes:       readInt("WK_REPORT_MAX_BODY_BYTES", 16<<10, 1<<10, 1<<20),
		LLMBudget:          time.Duration(readInt("WK_REPORT_LLM_BUDGET_SECONDS", 180, 1, 3600)) * time.Second,
		LLMMaxOutputTokens: readInt("WK_REPORT_LLM_MAX_OUTPUT_TOKENS", 800, 1, math.MaxInt),
	}
	return cfg, errors.Join(errs...)
}
