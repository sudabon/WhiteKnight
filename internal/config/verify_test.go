package config

import (
	"testing"
	"time"
)

func TestConfig_VerifyCandidateTimeout(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		cfg, err := LoadFrom(mapLookup(validEnvMap()))
		if err != nil {
			t.Fatalf("LoadFrom() unexpected error: %v", err)
		}
		if cfg.Verify.CandidateTimeout != 10*time.Minute {
			t.Errorf("CandidateTimeout = %s, want 10m", cfg.Verify.CandidateTimeout)
		}
	})

	t.Run("lower_bound", func(t *testing.T) {
		env := validEnvMap()
		env["WK_VERIFY_CANDIDATE_TIMEOUT"] = "1s"
		cfg, err := LoadFrom(mapLookup(env))
		if err != nil {
			t.Fatalf("LoadFrom() unexpected error: %v", err)
		}
		if cfg.Verify.CandidateTimeout != time.Second {
			t.Errorf("CandidateTimeout = %s, want 1s", cfg.Verify.CandidateTimeout)
		}
	})

	t.Run("upper_bound", func(t *testing.T) {
		env := validEnvMap()
		env["WK_VERIFY_CANDIDATE_TIMEOUT"] = "1h"
		cfg, err := LoadFrom(mapLookup(env))
		if err != nil {
			t.Fatalf("LoadFrom() unexpected error: %v", err)
		}
		if cfg.Verify.CandidateTimeout != time.Hour {
			t.Errorf("CandidateTimeout = %s, want 1h", cfg.Verify.CandidateTimeout)
		}
	})

	t.Run("out_of_range", func(t *testing.T) {
		for _, val := range []string{"999ms", "0s", "-1s", "1h1s", "2h", "not-a-duration"} {
			t.Run(val, func(t *testing.T) {
				env := validEnvMap()
				env["WK_VERIFY_CANDIDATE_TIMEOUT"] = val
				if _, err := LoadFrom(mapLookup(env)); err == nil {
					t.Fatalf("expected error for WK_VERIFY_CANDIDATE_TIMEOUT=%q", val)
				}
			})
		}
	})
}
