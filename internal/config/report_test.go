package config

import (
	"strings"
	"testing"
	"time"
)

func TestReportConfig(t *testing.T) {
	for _, tt := range []struct {
		name string
		env  map[string]string
		want Report
	}{
		{
			name: "defaults",
			want: Report{MaxBodyBytes: 16384, LLMBudget: 180 * time.Second, LLMMaxOutputTokens: 800},
		},
		{
			name: "lower_bounds",
			env: map[string]string{
				"WK_REPORT_MAX_BODY_BYTES":        "1024",
				"WK_REPORT_LLM_BUDGET_SECONDS":    "1",
				"WK_REPORT_LLM_MAX_OUTPUT_TOKENS": "1",
			},
			want: Report{MaxBodyBytes: 1024, LLMBudget: time.Second, LLMMaxOutputTokens: 1},
		},
		{
			name: "upper_bounds",
			env: map[string]string{
				"WK_REPORT_MAX_BODY_BYTES":        "1048576",
				"WK_REPORT_LLM_BUDGET_SECONDS":    "3600",
				"WK_REPORT_LLM_MAX_OUTPUT_TOKENS": "1200",
			},
			want: Report{MaxBodyBytes: 1048576, LLMBudget: time.Hour, LLMMaxOutputTokens: 1200},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			env := validEnvMap()
			for key, value := range tt.env {
				env[key] = value
			}
			cfg, err := LoadFrom(mapLookup(env))
			if err != nil {
				t.Fatalf("LoadFrom(): %v", err)
			}
			if cfg.Report != tt.want {
				t.Errorf("Report = %+v, want %+v", cfg.Report, tt.want)
			}
		})
	}
}

func TestReportConfigInvalid(t *testing.T) {
	for _, tt := range []struct {
		variable string
		values   []string
	}{
		{"WK_REPORT_MAX_BODY_BYTES", []string{"1023", "1048577", "not-an-integer"}},
		{"WK_REPORT_LLM_BUDGET_SECONDS", []string{"0", "3601", "1s"}},
		{"WK_REPORT_LLM_MAX_OUTPUT_TOKENS", []string{"0", "-1", "1.5", "99999999999999999999999999"}},
	} {
		for _, value := range tt.values {
			t.Run(tt.variable+"="+value, func(t *testing.T) {
				env := validEnvMap()
				env[tt.variable] = value
				if _, err := LoadFrom(mapLookup(env)); err == nil || !strings.Contains(err.Error(), tt.variable) {
					t.Fatalf("LoadFrom() error = %v, want error naming %s", err, tt.variable)
				}
			})
		}
	}
}
