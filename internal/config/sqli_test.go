package config

import (
	"slices"
	"strings"
	"testing"
)

func TestLoadSQLiFrom(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		cfg, err := LoadSQLiFrom(mapLookup(nil))
		if err != nil {
			t.Fatalf("LoadSQLiFrom(nil): %v", err)
		}
		if cfg.TimeDelaySeconds != 3 || cfg.TimingRounds != 3 || cfg.BooleanRounds != 3 {
			t.Errorf("got %+v, want 3/3/3", cfg)
		}
		if !slices.Equal(cfg.Dialects, []string{"postgresql", "mysql"}) {
			t.Errorf("Dialects = %v, want [postgresql mysql]", cfg.Dialects)
		}
	})

	t.Run("valid_overrides", func(t *testing.T) {
		cfg, err := LoadSQLiFrom(mapLookup(map[string]string{
			"WK_SQLI_TIME_DELAY_SECONDS": "10",
			"WK_SQLI_TIMING_ROUNDS":      "2",
			"WK_SQLI_BOOLEAN_ROUNDS":     "5",
			"WK_SQLI_DIALECTS":           "mysql",
		}))
		if err != nil {
			t.Fatalf("LoadSQLiFrom: %v", err)
		}
		if cfg.TimeDelaySeconds != 10 || cfg.TimingRounds != 2 || cfg.BooleanRounds != 5 {
			t.Errorf("got %+v, want 10/2/5", cfg)
		}
		if !slices.Equal(cfg.Dialects, []string{"mysql"}) {
			t.Errorf("Dialects = %v, want [mysql]", cfg.Dialects)
		}
	})

	t.Run("dialect_canonical_order", func(t *testing.T) {
		cfg, err := LoadSQLiFrom(mapLookup(map[string]string{
			"WK_SQLI_DIALECTS": "MySQL, PostgreSQL",
		}))
		if err != nil {
			t.Fatalf("LoadSQLiFrom: %v", err)
		}
		if !slices.Equal(cfg.Dialects, []string{"postgresql", "mysql"}) {
			t.Errorf("Dialects = %v, want [postgresql mysql]", cfg.Dialects)
		}
	})

	t.Run("invalid_values", func(t *testing.T) {
		cases := []struct {
			name    string
			env     map[string]string
			wantKey string
		}{
			{"delay_too_high", map[string]string{"WK_SQLI_TIME_DELAY_SECONDS": "11"}, "sqli_time_delay_seconds"},
			{"delay_zero", map[string]string{"WK_SQLI_TIME_DELAY_SECONDS": "0"}, "sqli_time_delay_seconds"},
			{"delay_non_int", map[string]string{"WK_SQLI_TIME_DELAY_SECONDS": "abc"}, "sqli_time_delay_seconds"},
			{"timing_rounds_low", map[string]string{"WK_SQLI_TIMING_ROUNDS": "1"}, "sqli_timing_rounds"},
			{"timing_rounds_high", map[string]string{"WK_SQLI_TIMING_ROUNDS": "6"}, "sqli_timing_rounds"},
			{"boolean_rounds_low", map[string]string{"WK_SQLI_BOOLEAN_ROUNDS": "1"}, "sqli_boolean_rounds"},
			{"boolean_rounds_high", map[string]string{"WK_SQLI_BOOLEAN_ROUNDS": "6"}, "sqli_boolean_rounds"},
			{"empty_dialects", map[string]string{"WK_SQLI_DIALECTS": ""}, "sqli_dialects"},
			{"unknown_dialect", map[string]string{"WK_SQLI_DIALECTS": "sqlite"}, "sqli_dialects"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := LoadSQLiFrom(mapLookup(tc.env))
				if err == nil {
					t.Fatalf("expected error for %s", tc.name)
				}
				if !strings.Contains(err.Error(), tc.wantKey) {
					t.Errorf("error %q does not contain setting name %q", err.Error(), tc.wantKey)
				}
			})
		}
	})

	t.Run("loaded_in_config_LoadFrom", func(t *testing.T) {
		env := validEnvMap()
		env["WK_SQLI_TIME_DELAY_SECONDS"] = "5"
		env["WK_SQLI_DIALECTS"] = "postgresql"
		cfg, err := LoadFrom(mapLookup(env))
		if err != nil {
			t.Fatalf("LoadFrom: %v", err)
		}
		if cfg.SQLi.TimeDelaySeconds != 5 || !slices.Equal(cfg.SQLi.Dialects, []string{"postgresql"}) {
			t.Errorf("cfg.SQLi = %+v", cfg.SQLi)
		}
	})
}
