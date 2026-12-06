package config

import (
	"testing"
	"time"
)

func TestPlanTimeouts(t *testing.T) {
	t.Run("defaults_applied", func(t *testing.T) {
		cfg, err := LoadFrom(mapLookup(validEnvMap()))
		if err != nil {
			t.Fatalf("LoadFrom() unexpected error: %v", err)
		}
		if cfg.Plan.PlanTimeout != 10*time.Second {
			t.Errorf("PlanTimeout = %s, want 10s", cfg.Plan.PlanTimeout)
		}
		if cfg.Plan.ReplanTimeout != 60*time.Second {
			t.Errorf("ReplanTimeout = %s, want 60s", cfg.Plan.ReplanTimeout)
		}
	})

	t.Run("custom_valid_values", func(t *testing.T) {
		env := validEnvMap()
		env["WK_PLAN_TIMEOUT"] = "25s"
		env["WK_REPLAN_TIMEOUT"] = "2m"

		cfg, err := LoadFrom(mapLookup(env))
		if err != nil {
			t.Fatalf("LoadFrom() unexpected error: %v", err)
		}
		if cfg.Plan.PlanTimeout != 25*time.Second {
			t.Errorf("PlanTimeout = %s, want 25s", cfg.Plan.PlanTimeout)
		}
		if cfg.Plan.ReplanTimeout != 2*time.Minute {
			t.Errorf("ReplanTimeout = %s, want 2m", cfg.Plan.ReplanTimeout)
		}
	})

	invalidCases := []struct {
		name string
		key  string
		val  string
	}{
		{name: "plan_timeout_zero", key: "WK_PLAN_TIMEOUT", val: "0s"},
		{name: "plan_timeout_negative", key: "WK_PLAN_TIMEOUT", val: "-5s"},
		{name: "plan_timeout_invalid", key: "WK_PLAN_TIMEOUT", val: "not-a-duration"},
		{name: "replan_timeout_zero", key: "WK_REPLAN_TIMEOUT", val: "0s"},
		{name: "replan_timeout_negative", key: "WK_REPLAN_TIMEOUT", val: "-1m"},
		{name: "replan_timeout_invalid", key: "WK_REPLAN_TIMEOUT", val: "abc"},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			env := validEnvMap()
			env[tc.key] = tc.val
			if _, err := LoadFrom(mapLookup(env)); err == nil {
				t.Fatalf("expected error for %s=%q", tc.key, tc.val)
			}
		})
	}
}
