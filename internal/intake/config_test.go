package intake

import (
	"encoding/base64"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/sudabon/whiteknight/internal/config"
)

func TestConfig(t *testing.T) {
	base := map[string]string{
		"WK_DATABASE_URL": "postgres://db.test/whiteknight", "WK_OPERATORS_FILE": "operators.yaml",
		"WK_KEKS": "test:" + base64.StdEncoding.EncodeToString(make([]byte, 32)), "WK_ACTIVE_KEK_ID": "test",
		"WK_BLOB_DIR": "blobs", "WK_INTAKE_SOURCES_DIR": "sources",
	}
	load := func(env map[string]string) (config.Config, error) {
		return config.LoadFrom(func(key string) (string, bool) {
			value, ok := env[key]
			return value, ok
		})
	}
	t.Run("defaults", func(t *testing.T) {
		got, err := load(base)
		want := config.Intake{
			SourcesDir: "sources", MaxZipBytes: 200 << 20, MaxOpenAPIBytes: 10 << 20, MaxEntries: 100_000,
			MaxTotalBytes: 1 << 30, MaxFileBytes: 100 << 20, MaxCompressionRatio: 100,
			MaxPathBytes: 1024, MaxSegmentBytes: 255, MaxDepth: 64, Timeout: 5 * time.Minute, MaxConcurrent: 2,
		}
		if err != nil || got.Intake != want {
			t.Fatalf("intake config = %+v, %v, want %+v", got.Intake, err, want)
		}
	})
	t.Run("overrides", func(t *testing.T) {
		env := maps.Clone(base)
		maps.Copy(env, map[string]string{
			"WK_INTAKE_SOURCES_DIR": "custom", "WK_INTAKE_MAX_ZIP_BYTES": "10", "WK_INTAKE_MAX_OPENAPI_BYTES": "11",
			"WK_INTAKE_MAX_ENTRIES": "12", "WK_INTAKE_MAX_TOTAL_BYTES": "14", "WK_INTAKE_MAX_FILE_BYTES": "14",
			"WK_INTAKE_MAX_COMPRESSION_RATIO": "15", "WK_INTAKE_MAX_PATH_BYTES": "17", "WK_INTAKE_MAX_SEGMENT_BYTES": "17",
			"WK_INTAKE_MAX_DEPTH": "18", "WK_INTAKE_TIMEOUT": "19s", "WK_INTAKE_MAX_CONCURRENT": "20",
		})
		got, err := load(env)
		want := config.Intake{
			SourcesDir: "custom", MaxZipBytes: 10, MaxOpenAPIBytes: 11, MaxEntries: 12,
			MaxTotalBytes: 14, MaxFileBytes: 14, MaxCompressionRatio: 15, MaxPathBytes: 17,
			MaxSegmentBytes: 17, MaxDepth: 18, Timeout: 19 * time.Second, MaxConcurrent: 20,
		}
		if err != nil || got.Intake != want {
			t.Fatalf("intake config = %+v, %v, want %+v", got.Intake, err, want)
		}
	})
	for _, tc := range []struct{ key, value, reason string }{
		{"WK_INTAKE_SOURCES_DIR", "", "WK_INTAKE_SOURCES_DIR is required"},
		{"WK_INTAKE_MAX_ZIP_BYTES", "0", "WK_INTAKE_MAX_ZIP_BYTES must be a positive integer"},
		{"WK_INTAKE_MAX_ENTRIES", "-1", "WK_INTAKE_MAX_ENTRIES must be a positive integer"},
		{"WK_INTAKE_MAX_CONCURRENT", "-3", "WK_INTAKE_MAX_CONCURRENT must be a positive integer"},
		{"WK_INTAKE_TIMEOUT", "0s", "WK_INTAKE_TIMEOUT must be a positive duration"},
		{"WK_INTAKE_MAX_TOTAL_BYTES", "1", "WK_INTAKE_MAX_FILE_BYTES must not exceed WK_INTAKE_MAX_TOTAL_BYTES"},
		{"WK_INTAKE_MAX_PATH_BYTES", "1", "WK_INTAKE_MAX_SEGMENT_BYTES must not exceed WK_INTAKE_MAX_PATH_BYTES"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			env := maps.Clone(base)
			if tc.value == "" {
				delete(env, tc.key)
			} else {
				env[tc.key] = tc.value
			}
			if _, err := load(env); err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("LoadFrom error = %v, want %s", err, tc.reason)
			}
		})
	}
}
