package config

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestLoadOperators_Valid(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "operators.yaml")
	h1 := sha256Hex("token-one-123456789012345678901234567890")
	h2 := sha256Hex("token-two-123456789012345678901234567890")

	content := "operators:\n" +
		"  - id: alice\n" +
		"    token_sha256: \"" + h1 + "\"\n" +
		"  - id: bob.ops_1-2\n" +
		"    token_sha256: \"" + strings.ToUpper(h2) + "\"\n"

	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	ops, err := LoadOperators(p)
	if err != nil {
		t.Fatalf("LoadOperators() unexpected error: %v", err)
	}
	if len(ops) != 2 {
		t.Fatalf("len(ops) = %d, want 2", len(ops))
	}
	if ops[0].ID != "alice" || hex.EncodeToString(ops[0].TokenSHA256[:]) != h1 {
		t.Errorf("ops[0] mismatch: %+v", ops[0])
	}
	if ops[1].ID != "bob.ops_1-2" || hex.EncodeToString(ops[1].TokenSHA256[:]) != h2 {
		t.Errorf("ops[1] mismatch: %+v", ops[1])
	}
}

func TestLoadOperators_Invalid(t *testing.T) {
	validHash1 := sha256Hex("valid-token-1-abcdefghijklmnopqrstuvwxyz")
	validHash2 := sha256Hex("valid-token-2-abcdefghijklmnopqrstuvwxyz")
	plaintextSecret := "plaintext-operator-token-must-not-leak-1234567890"
	nonHex64 := strings.Repeat("z", 64)

	cases := []struct {
		name           string
		yaml           string
		wantContains   string
		forbidContains []string
	}{
		{
			name: "zero_operators",
			yaml: "operators: []\n",
		},
		{
			name:           "invalid_id_uppercase",
			yaml:           "operators:\n  - id: Alice\n    token_sha256: \"" + validHash1 + "\"\n",
			forbidContains: []string{validHash1},
		},
		{
			name:           "invalid_id_leading_dot",
			yaml:           "operators:\n  - id: .alice\n    token_sha256: \"" + validHash1 + "\"\n",
			forbidContains: []string{validHash1},
		},
		{
			name:           "invalid_id_too_long",
			yaml:           "operators:\n  - id: " + strings.Repeat("a", 65) + "\n    token_sha256: \"" + validHash1 + "\"\n",
			forbidContains: []string{validHash1},
		},
		{
			name:           "reserved_system_id",
			yaml:           "operators:\n  - id: system\n    token_sha256: \"" + validHash1 + "\"\n",
			wantContains:   "system",
			forbidContains: []string{validHash1},
		},
		{
			name: "duplicate_id",
			yaml: "operators:\n" +
				"  - id: alice\n    token_sha256: \"" + validHash1 + "\"\n" +
				"  - id: alice\n    token_sha256: \"" + validHash2 + "\"\n",
			wantContains:   "alice",
			forbidContains: []string{validHash1, validHash2},
		},
		{
			name:           "plaintext_instead_of_hash",
			yaml:           "operators:\n  - id: alice\n    token_sha256: \"" + plaintextSecret + "\"\n",
			forbidContains: []string{plaintextSecret},
		},
		{
			name:           "non_hex_64_chars",
			yaml:           "operators:\n  - id: alice\n    token_sha256: \"" + nonHex64 + "\"\n",
			forbidContains: []string{nonHex64},
		},
		{
			name: "duplicate_hash",
			yaml: "operators:\n" +
				"  - id: alice\n    token_sha256: \"" + validHash1 + "\"\n" +
				"  - id: bob\n    token_sha256: \"" + validHash1 + "\"\n",
			forbidContains: []string{validHash1},
		},
		{
			name:           "invalid_yaml_syntax",
			yaml:           "operators:\n  - id: [broken\n    token_sha256: " + plaintextSecret + "\n",
			forbidContains: []string{plaintextSecret},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "operators.yaml")
			if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
				t.Fatalf("write file: %v", err)
			}
			_, err := LoadOperators(p)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			msg := err.Error()
			if tc.wantContains != "" && !strings.Contains(msg, tc.wantContains) {
				t.Errorf("error %q does not contain %q", msg, tc.wantContains)
			}
			for _, forbidden := range tc.forbidContains {
				if strings.Contains(msg, forbidden) {
					t.Errorf("error %q leaked sensitive value %q", msg, forbidden)
				}
			}
		})
	}

	t.Run("missing_file", func(t *testing.T) {
		if _, err := LoadOperators(filepath.Join(t.TempDir(), "does-not-exist.yaml")); err == nil {
			t.Fatal("expected error for missing file")
		}
	})
}
