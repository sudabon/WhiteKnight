package server

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestLogger_JSONLevel(t *testing.T) {
	t.Run("info_suppresses_debug", func(t *testing.T) {
		var buf bytes.Buffer
		logger := NewLogger(&buf, slog.LevelInfo)
		logger.Debug("hidden debug message")
		logger.Info("visible info message", "component", "test")

		lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
		if len(lines) != 1 {
			t.Fatalf("expected 1 log line, got %d: %s", len(lines), buf.String())
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
			t.Fatalf("log line is not valid JSON: %v", err)
		}
		if entry["msg"] != "visible info message" {
			t.Errorf("msg = %v, want visible info message", entry["msg"])
		}
		if entry["level"] != "INFO" {
			t.Errorf("level = %v, want INFO", entry["level"])
		}
	})

	t.Run("debug_emits_debug", func(t *testing.T) {
		var buf bytes.Buffer
		logger := NewLogger(&buf, slog.LevelDebug)
		logger.Debug("visible debug message")
		logger.Info("visible info message")

		lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
		if len(lines) != 2 {
			t.Fatalf("expected 2 log lines, got %d: %s", len(lines), buf.String())
		}
		var first map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
			t.Fatalf("log line is not valid JSON: %v", err)
		}
		if first["level"] != "DEBUG" || first["msg"] != "visible debug message" {
			t.Errorf("unexpected first entry: %v", first)
		}
	})
}
