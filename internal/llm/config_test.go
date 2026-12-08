package llm_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/sudabon/whiteknight/internal/llm"
)

const testAPIKey = "sk-test-SECRET-0123456789abcdef"

func lookupMap(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestLoadConfig_Defaults(t *testing.T) {
	cfg, err := llm.LoadConfig(lookupMap(nil))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Enabled {
		t.Error("LLM must be disabled by default")
	}
	if cfg.Timeout != 60*time.Second || cfg.MaxConcurrency != 2 || cfg.MaxOutputTokens != 1024 ||
		cfg.MaxPromptBytes != 262144 || cfg.MaxTokensParam != llm.ParamMaxTokens || cfg.APIKey.IsSet() ||
		cfg.BaseURL != nil || cfg.Model != "" || cfg.PricingFile != "" {
		t.Errorf("defaults = %+v", cfg)
	}
}

func TestLoadConfig_Valid(t *testing.T) {
	cfg, err := llm.LoadConfig(lookupMap(map[string]string{
		llm.EnvEnabled:         "true",
		llm.EnvBaseURL:         "https://llm.example.com/v1",
		llm.EnvModel:           "commercial-model",
		llm.EnvAPIKey:          testAPIKey,
		llm.EnvTimeoutSeconds:  "5",
		llm.EnvMaxConcurrency:  "4",
		llm.EnvMaxOutputTokens: "256",
		llm.EnvMaxPromptBytes:  "1000",
		llm.EnvMaxTokensParam:  "max_completion_tokens",
		llm.EnvPricingFile:     "/etc/wk/pricing.yaml",
	}))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !cfg.Enabled || cfg.BaseURL.String() != "https://llm.example.com/v1" || cfg.Model != "commercial-model" ||
		cfg.APIKey.Reveal() != testAPIKey || cfg.Timeout != 5*time.Second || cfg.MaxConcurrency != 4 ||
		cfg.MaxOutputTokens != 256 || cfg.MaxPromptBytes != 1000 || cfg.MaxTokensParam != llm.ParamMaxCompletionTokens ||
		cfg.PricingFile != "/etc/wk/pricing.yaml" {
		t.Errorf("config = %+v", cfg)
	}
}

func TestLoadConfig_Invalid(t *testing.T) {
	enabled := func(overrides map[string]string) map[string]string {
		env := map[string]string{
			llm.EnvEnabled: "true",
			llm.EnvBaseURL: "http://llm.internal:8000/v1",
			llm.EnvModel:   "local-model",
			llm.EnvAPIKey:  testAPIKey,
		}
		for k, v := range overrides {
			if v == "" {
				delete(env, k)
				continue
			}
			env[k] = v
		}
		return env
	}
	cases := []struct {
		name    string
		env     map[string]string
		wantVar string
	}{
		{"enabled not bool", enabled(map[string]string{llm.EnvEnabled: "yes"}), llm.EnvEnabled},
		{"base url missing", enabled(map[string]string{llm.EnvBaseURL: ""}), llm.EnvBaseURL},
		{"model missing", enabled(map[string]string{llm.EnvModel: ""}), llm.EnvModel},
		{"ftp scheme", enabled(map[string]string{llm.EnvBaseURL: "ftp://llm.internal/v1"}), llm.EnvBaseURL},
		{"userinfo", enabled(map[string]string{llm.EnvBaseURL: "https://user:" + testAPIKey + "@llm.example.com/v1"}), llm.EnvBaseURL},
		{"query", enabled(map[string]string{llm.EnvBaseURL: "https://llm.example.com/v1?key=" + testAPIKey}), llm.EnvBaseURL},
		{"empty query", enabled(map[string]string{llm.EnvBaseURL: "https://llm.example.com/v1?"}), llm.EnvBaseURL},
		{"fragment", enabled(map[string]string{llm.EnvBaseURL: "https://llm.example.com/v1#frag"}), llm.EnvBaseURL},
		{"no host", enabled(map[string]string{llm.EnvBaseURL: "http:///v1"}), llm.EnvBaseURL},
		{"relative", enabled(map[string]string{llm.EnvBaseURL: "/v1"}), llm.EnvBaseURL},
		{"timeout zero", enabled(map[string]string{llm.EnvTimeoutSeconds: "0"}), llm.EnvTimeoutSeconds},
		{"timeout negative", enabled(map[string]string{llm.EnvTimeoutSeconds: "-5"}), llm.EnvTimeoutSeconds},
		{"timeout not integer", enabled(map[string]string{llm.EnvTimeoutSeconds: "1.5"}), llm.EnvTimeoutSeconds},
		{"timeout overflow", enabled(map[string]string{llm.EnvTimeoutSeconds: "9223372036854775807"}), llm.EnvTimeoutSeconds},
		{"concurrency zero", enabled(map[string]string{llm.EnvMaxConcurrency: "0"}), llm.EnvMaxConcurrency},
		{"output tokens negative", enabled(map[string]string{llm.EnvMaxOutputTokens: "-1"}), llm.EnvMaxOutputTokens},
		{"prompt bytes zero", enabled(map[string]string{llm.EnvMaxPromptBytes: "0"}), llm.EnvMaxPromptBytes},
		{"unknown max tokens param", enabled(map[string]string{llm.EnvMaxTokensParam: "max_output_tokens"}), llm.EnvMaxTokensParam},
		{"invalid base url while disabled", map[string]string{llm.EnvBaseURL: "ftp://llm.internal/v1", llm.EnvAPIKey: testAPIKey}, llm.EnvBaseURL},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := llm.LoadConfig(lookupMap(tc.env))
			if err == nil {
				t.Fatal("LoadConfig succeeded, want error")
			}
			if !strings.Contains(err.Error(), tc.wantVar) {
				t.Errorf("error %q does not name %s", err, tc.wantVar)
			}
			if strings.Contains(err.Error(), testAPIKey) {
				t.Errorf("error leaked the API key: %q", err)
			}
		})
	}
}

func TestLoadConfig_PlaintextAPIKey(t *testing.T) {
	base := map[string]string{llm.EnvEnabled: "true", llm.EnvModel: "m", llm.EnvBaseURL: "http://llm.internal:8000/v1"}
	cfg, err := llm.LoadConfig(lookupMap(base))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PlaintextAPIKey() {
		t.Error("no API key must not be reported as plaintext")
	}
	base[llm.EnvAPIKey] = testAPIKey
	if cfg, err = llm.LoadConfig(lookupMap(base)); err != nil || !cfg.PlaintextAPIKey() {
		t.Errorf("http + API key: PlaintextAPIKey = false, err = %v", err)
	}
	base[llm.EnvBaseURL] = "https://llm.example.com/v1"
	if cfg, err = llm.LoadConfig(lookupMap(base)); err != nil || cfg.PlaintextAPIKey() {
		t.Errorf("https + API key: PlaintextAPIKey = true, err = %v", err)
	}
}

func TestAPIKey_Redacted(t *testing.T) {
	key := llm.NewAPIKey(testAPIKey)
	cfg := llm.DefaultConfig()
	cfg.APIKey = key

	var outputs []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		outputs = append(outputs, fmt.Sprintf(verb, key), fmt.Sprintf(verb, cfg), fmt.Sprintf(verb, &cfg))
	}
	outputs = append(outputs, key.String(), fmt.Sprint(key), fmt.Sprintln(key))
	for _, out := range outputs {
		if strings.Contains(out, testAPIKey) {
			t.Errorf("fmt output leaked the key: %q", out)
		}
	}
	if got := fmt.Sprintf("%v", key); got != "****" {
		t.Errorf("%%v = %q, want ****", got)
	}

	var jsonLog, textLog bytes.Buffer
	slog.New(slog.NewJSONHandler(&jsonLog, nil)).Info("cfg", "api_key", key, "config", cfg, "key_any", any(key))
	slog.New(slog.NewTextHandler(&textLog, nil)).Info("cfg", "api_key", key, "config", cfg)
	for _, out := range []string{jsonLog.String(), textLog.String()} {
		if strings.Contains(out, testAPIKey) {
			t.Errorf("slog output leaked the key: %s", out)
		}
		if !strings.Contains(out, "****") {
			t.Errorf("slog output does not show ****: %s", out)
		}
	}

	raw, err := json.Marshal(map[string]any{"key": key, "config": cfg})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), testAPIKey) {
		t.Errorf("JSON leaked the key: %s", raw)
	}
	if key.Reveal() != testAPIKey {
		t.Error("Reveal must return the raw key")
	}
}
