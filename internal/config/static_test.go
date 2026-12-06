package config

import (
	"testing"
	"time"
)

func TestStaticAnalysisConfig(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		cfg, err := LoadFrom(mapLookup(validEnvMap()))
		if err != nil {
			t.Fatalf("LoadFrom() unexpected error: %v", err)
		}
		got := cfg.Static
		want := DefaultStaticAnalysis()
		if got != want {
			t.Errorf("Static = %+v, want %+v", got, want)
		}
		if got.SemgrepPath != "semgrep" {
			t.Errorf("SemgrepPath = %q, want semgrep", got.SemgrepPath)
		}
		if got.SemgrepMinVersion != DefaultSemgrepMinVersion {
			t.Errorf("SemgrepMinVersion = %q, want %q", got.SemgrepMinVersion, DefaultSemgrepMinVersion)
		}
		if got.StaticTimeout != 10*time.Minute {
			t.Errorf("StaticTimeout = %s, want 10m", got.StaticTimeout)
		}
		if got.StaticFileTimeout != 30*time.Second {
			t.Errorf("StaticFileTimeout = %s, want 30s", got.StaticFileTimeout)
		}
		if got.StaticMaxMemoryMB != 2048 {
			t.Errorf("StaticMaxMemoryMB = %d, want 2048", got.StaticMaxMemoryMB)
		}
		if got.StaticMaxOutputBytes != 64<<20 {
			t.Errorf("StaticMaxOutputBytes = %d, want %d", got.StaticMaxOutputBytes, 64<<20)
		}
		if got.StaticMaxFileBytes != 1<<20 {
			t.Errorf("StaticMaxFileBytes = %d, want %d", got.StaticMaxFileBytes, 1<<20)
		}
		if got.StaticJobs != 2 {
			t.Errorf("StaticJobs = %d, want 2", got.StaticJobs)
		}
		if got.ProposeTimeout != 2*time.Minute {
			t.Errorf("ProposeTimeout = %s, want 2m", got.ProposeTimeout)
		}
	})

	t.Run("custom_values", func(t *testing.T) {
		env := validEnvMap()
		env["WK_SEMGREP_PATH"] = "/usr/local/bin/semgrep"
		env["WK_SEMGREP_MIN_VERSION"] = "1.150.0"
		env["WK_STATIC_TIMEOUT"] = "5m"
		env["WK_STATIC_FILE_TIMEOUT"] = "15s"
		env["WK_STATIC_MAX_MEMORY_MB"] = "1024"
		env["WK_STATIC_MAX_OUTPUT_BYTES"] = "1048576"
		env["WK_STATIC_MAX_FILE_BYTES"] = "524288"
		env["WK_STATIC_JOBS"] = "4"
		env["WK_PROPOSE_TIMEOUT"] = "1m"

		cfg, err := LoadFrom(mapLookup(env))
		if err != nil {
			t.Fatalf("LoadFrom() unexpected error: %v", err)
		}
		got := cfg.Static
		if got.SemgrepPath != "/usr/local/bin/semgrep" ||
			got.SemgrepMinVersion != "1.150.0" ||
			got.StaticTimeout != 5*time.Minute ||
			got.StaticFileTimeout != 15*time.Second ||
			got.StaticMaxMemoryMB != 1024 ||
			got.StaticMaxOutputBytes != 1048576 ||
			got.StaticMaxFileBytes != 524288 ||
			got.StaticJobs != 4 ||
			got.ProposeTimeout != time.Minute {
			t.Errorf("unexpected custom Static config: %+v", got)
		}
	})

	invalidCases := []struct {
		name string
		key  string
		val  string
	}{
		{"min_version_not_semver", "WK_SEMGREP_MIN_VERSION", "1.2"},
		{"min_version_with_v", "WK_SEMGREP_MIN_VERSION", "v1.2.3"},
		{"min_version_non_numeric", "WK_SEMGREP_MIN_VERSION", "1.2.beta"},
		{"min_version_negative", "WK_SEMGREP_MIN_VERSION", "1.-2.3"},
		{"static_timeout_zero", "WK_STATIC_TIMEOUT", "0s"},
		{"static_timeout_negative", "WK_STATIC_TIMEOUT", "-5s"},
		{"static_timeout_invalid", "WK_STATIC_TIMEOUT", "abc"},
		{"file_timeout_zero", "WK_STATIC_FILE_TIMEOUT", "0s"},
		{"file_timeout_negative", "WK_STATIC_FILE_TIMEOUT", "-1s"},
		{"max_memory_zero", "WK_STATIC_MAX_MEMORY_MB", "0"},
		{"max_memory_negative", "WK_STATIC_MAX_MEMORY_MB", "-128"},
		{"max_output_zero", "WK_STATIC_MAX_OUTPUT_BYTES", "0"},
		{"max_output_negative", "WK_STATIC_MAX_OUTPUT_BYTES", "-1"},
		{"max_file_zero", "WK_STATIC_MAX_FILE_BYTES", "0"},
		{"max_file_negative", "WK_STATIC_MAX_FILE_BYTES", "-1"},
		{"jobs_zero", "WK_STATIC_JOBS", "0"},
		{"jobs_negative", "WK_STATIC_JOBS", "-2"},
		{"propose_timeout_zero", "WK_PROPOSE_TIMEOUT", "0s"},
		{"propose_timeout_negative", "WK_PROPOSE_TIMEOUT", "-10s"},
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
