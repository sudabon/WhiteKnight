package config

import (
	"strings"
	"testing"
	"time"
)

func TestLoad_SenderDefaults(t *testing.T) {
	cfg, err := LoadFrom(mapLookup(validEnvMap()))
	if err != nil {
		t.Fatalf("LoadFrom() unexpected error: %v", err)
	}
	want := Sender{MaxRetries: 2, MaxRedirects: 5, MaxBodyBytes: 10 << 20, IdleConnTimeout: 30 * time.Second}
	if cfg.Sender != want {
		t.Fatalf("Sender = %+v, want %+v", cfg.Sender, want)
	}
}

func TestLoad_SenderCustom(t *testing.T) {
	env := validEnvMap()
	env["WK_SENDER_MAX_RETRIES"] = "0"
	env["WK_SENDER_MAX_REDIRECTS"] = "3"
	env["WK_AUDIT_MAX_BODY_BYTES"] = "1024"
	env["WK_SENDER_IDLE_CONN_TIMEOUT"] = "5s"
	cfg, err := LoadFrom(mapLookup(env))
	if err != nil {
		t.Fatalf("LoadFrom() unexpected error: %v", err)
	}
	want := Sender{MaxRetries: 0, MaxRedirects: 3, MaxBodyBytes: 1024, IdleConnTimeout: 5 * time.Second}
	if cfg.Sender != want {
		t.Fatalf("Sender = %+v, want %+v", cfg.Sender, want)
	}
}

func TestLoad_SenderInvalid(t *testing.T) {
	for name, value := range map[string]string{
		"WK_SENDER_MAX_RETRIES":       "-1",
		"WK_SENDER_MAX_REDIRECTS":     "0",
		"WK_AUDIT_MAX_BODY_BYTES":     "abc",
		"WK_SENDER_IDLE_CONN_TIMEOUT": "-5s",
	} {
		t.Run(name, func(t *testing.T) {
			env := validEnvMap()
			env[name] = value
			_, err := LoadFrom(mapLookup(env))
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("LoadFrom() error = %v, want error mentioning %s", err, name)
			}
		})
	}
}
