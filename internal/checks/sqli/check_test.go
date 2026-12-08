package sqli_test

import (
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/checks/sqli"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/model"
)

func TestCheckIdentity(t *testing.T) {
	chk, err := sqli.New(config.DefaultSQLi())
	if err != nil {
		t.Fatalf("sqli.New(DefaultSQLi): %v", err)
	}
	if got := chk.Class(); got != model.ClassInjection {
		t.Errorf("Class() = %q, want %q", got, model.ClassInjection)
	}
	if chk.Destructive() {
		t.Error("Destructive() = true, want false")
	}
}

func TestConfigValidation(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*config.SQLi)
		wantKey string
	}{
		{
			name:    "delay_too_high",
			mutate:  func(c *config.SQLi) { c.TimeDelaySeconds = 11 },
			wantKey: "sqli_time_delay_seconds",
		},
		{
			name:    "delay_too_low",
			mutate:  func(c *config.SQLi) { c.TimeDelaySeconds = 0 },
			wantKey: "sqli_time_delay_seconds",
		},
		{
			name:    "timing_rounds_too_low",
			mutate:  func(c *config.SQLi) { c.TimingRounds = 1 },
			wantKey: "sqli_timing_rounds",
		},
		{
			name:    "timing_rounds_too_high",
			mutate:  func(c *config.SQLi) { c.TimingRounds = 6 },
			wantKey: "sqli_timing_rounds",
		},
		{
			name:    "boolean_rounds_too_low",
			mutate:  func(c *config.SQLi) { c.BooleanRounds = 1 },
			wantKey: "sqli_boolean_rounds",
		},
		{
			name:    "boolean_rounds_too_high",
			mutate:  func(c *config.SQLi) { c.BooleanRounds = 6 },
			wantKey: "sqli_boolean_rounds",
		},
		{
			name:    "empty_dialects",
			mutate:  func(c *config.SQLi) { c.Dialects = nil },
			wantKey: "sqli_dialects",
		},
		{
			name:    "unknown_dialect",
			mutate:  func(c *config.SQLi) { c.Dialects = []string{"oracle"} },
			wantKey: "sqli_dialects",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultSQLi()
			tc.mutate(&cfg)
			chk, err := sqli.New(cfg)
			if err == nil {
				t.Fatalf("sqli.New(%+v) succeeded (%v), want error", cfg, chk)
			}
			if !strings.Contains(err.Error(), tc.wantKey) {
				t.Errorf("error %q does not mention setting %q", err.Error(), tc.wantKey)
			}
		})
	}
}
