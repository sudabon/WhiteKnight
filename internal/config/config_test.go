package config

import (
	"encoding/base64"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func validKEKB64(seed byte) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func validEnvMap() map[string]string {
	return map[string]string{
		"WK_DATABASE_URL":       "postgres://user:supersecretpass@localhost:5432/whiteknight",
		"WK_OPERATORS_FILE":     "/etc/whiteknight/operators.yaml",
		"WK_KEKS":               "k1:" + validKEKB64(1) + ",k2:" + validKEKB64(2),
		"WK_ACTIVE_KEK_ID":      "k1",
		"WK_BLOB_DIR":           "/var/lib/whiteknight/blobs",
		"WK_INTAKE_SOURCES_DIR": "/var/lib/whiteknight/sources",
	}
}

func mapLookup(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestLoad_DefaultsApplied(t *testing.T) {
	cfg, err := LoadFrom(mapLookup(validEnvMap()))
	if err != nil {
		t.Fatalf("LoadFrom() unexpected error: %v", err)
	}
	if cfg.HTTPAddr != "127.0.0.1:8080" {
		t.Errorf("HTTPAddr = %q, want 127.0.0.1:8080", cfg.HTTPAddr)
	}
	if cfg.WorkerConcurrency != 2 {
		t.Errorf("WorkerConcurrency = %d, want 2", cfg.WorkerConcurrency)
	}
	if cfg.ShutdownTimeout != 30*time.Second {
		t.Errorf("ShutdownTimeout = %s, want 30s", cfg.ShutdownTimeout)
	}
	if cfg.LogLevel != slog.LevelInfo {
		t.Errorf("LogLevel = %v, want info", cfg.LogLevel)
	}
	if cfg.WebDir != "" {
		t.Errorf("WebDir = %q, want empty", cfg.WebDir)
	}
	if len(cfg.KEKs) != 2 || len(cfg.KEKs["k1"]) != 32 || len(cfg.KEKs["k2"]) != 32 {
		t.Errorf("KEKs parsed incorrectly: %d keys", len(cfg.KEKs))
	}
}

func TestLoad_CustomOptionals(t *testing.T) {
	env := validEnvMap()
	env["WK_HTTP_ADDR"] = "0.0.0.0:9090"
	env["WK_WORKER_CONCURRENCY"] = "8"
	env["WK_SHUTDOWN_TIMEOUT"] = "45s"
	env["WK_LOG_LEVEL"] = "debug"
	env["WK_WEB_DIR"] = "/srv/web"

	cfg, err := LoadFrom(mapLookup(env))
	if err != nil {
		t.Fatalf("LoadFrom() unexpected error: %v", err)
	}
	if cfg.HTTPAddr != "0.0.0.0:9090" {
		t.Errorf("HTTPAddr = %q", cfg.HTTPAddr)
	}
	if cfg.WorkerConcurrency != 8 {
		t.Errorf("WorkerConcurrency = %d", cfg.WorkerConcurrency)
	}
	if cfg.ShutdownTimeout != 45*time.Second {
		t.Errorf("ShutdownTimeout = %s", cfg.ShutdownTimeout)
	}
	if cfg.LogLevel != slog.LevelDebug {
		t.Errorf("LogLevel = %v", cfg.LogLevel)
	}
	if cfg.WebDir != "/srv/web" {
		t.Errorf("WebDir = %q", cfg.WebDir)
	}
}

func TestLoad_MissingRequired(t *testing.T) {
	requiredKeys := []string{
		"WK_DATABASE_URL",
		"WK_OPERATORS_FILE",
		"WK_KEKS",
		"WK_ACTIVE_KEK_ID",
		"WK_BLOB_DIR",
		"WK_INTAKE_SOURCES_DIR",
	}
	for _, key := range requiredKeys {
		t.Run("missing_"+key, func(t *testing.T) {
			env := validEnvMap()
			delete(env, key)
			if _, err := LoadFrom(mapLookup(env)); err == nil {
				t.Fatalf("expected error when %s is missing", key)
			}
		})
	}
}

func TestLoad_InvalidKeysAndValues(t *testing.T) {
	shortKeyB64 := base64.StdEncoding.EncodeToString(make([]byte, 16))
	badB64Secret := "NOT_BASE64_SECRET_MATERIAL!!!"

	cases := []struct {
		name      string
		mutate    func(map[string]string)
		forbidStr string
	}{
		{
			name: "kek_not_32_bytes",
			mutate: func(m map[string]string) {
				m["WK_KEKS"] = "k1:" + shortKeyB64
			},
			forbidStr: shortKeyB64,
		},
		{
			name: "kek_invalid_base64",
			mutate: func(m map[string]string) {
				m["WK_KEKS"] = "k1:" + badB64Secret
			},
			forbidStr: badB64Secret,
		},
		{
			name: "active_kek_not_in_keks",
			mutate: func(m map[string]string) {
				m["WK_ACTIVE_KEK_ID"] = "missing-id"
			},
		},
		{
			name: "duplicate_kek_id",
			mutate: func(m map[string]string) {
				m["WK_KEKS"] = "k1:" + validKEKB64(1) + ",k1:" + validKEKB64(2)
			},
		},
		{
			name: "worker_concurrency_too_low",
			mutate: func(m map[string]string) {
				m["WK_WORKER_CONCURRENCY"] = "0"
			},
		},
		{
			name: "worker_concurrency_too_high",
			mutate: func(m map[string]string) {
				m["WK_WORKER_CONCURRENCY"] = "17"
			},
		},
		{
			name: "shutdown_timeout_non_positive",
			mutate: func(m map[string]string) {
				m["WK_SHUTDOWN_TIMEOUT"] = "0s"
			},
		},
		{
			name: "invalid_log_level",
			mutate: func(m map[string]string) {
				m["WK_LOG_LEVEL"] = "trace"
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := validEnvMap()
			tc.mutate(env)
			_, err := LoadFrom(mapLookup(env))
			if err == nil {
				t.Fatalf("expected error for case %s", tc.name)
			}
			if tc.forbidStr != "" && strings.Contains(err.Error(), tc.forbidStr) {
				t.Errorf("error message leaked secret material: %v", err)
			}
		})
	}
}

func TestConfigString_RedactsSecrets(t *testing.T) {
	env := validEnvMap()
	k1B64 := validKEKB64(1)
	k2B64 := validKEKB64(2)

	cfg, err := LoadFrom(mapLookup(env))
	if err != nil {
		t.Fatalf("LoadFrom() unexpected error: %v", err)
	}
	s := cfg.String()
	for _, secret := range []string{"supersecretpass", env["WK_DATABASE_URL"], k1B64, k2B64} {
		if strings.Contains(s, secret) {
			t.Errorf("Config.String() leaked %q in %q", secret, s)
		}
	}
	if !strings.Contains(s, "[REDACTED]") {
		t.Errorf("Config.String() should indicate redacted database URL: %q", s)
	}
}
