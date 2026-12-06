package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/config"
)

func makeOperator(id, token string) config.Operator {
	return config.Operator{
		ID:          id,
		TokenSHA256: sha256.Sum256([]byte(token)),
	}
}

func TestVerify_MatchesValidToken(t *testing.T) {
	tokAlice := "alice-token-0123456789abcdefghijklmnopqrstuvwxyz"
	tokBob := "bob-token-0123456789abcdefghijklmnopqrstuvwxyz01"

	a, err := NewAuthenticator([]config.Operator{
		makeOperator("alice", tokAlice),
		makeOperator("bob", tokBob),
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	id, ok := a.Verify(tokAlice)
	if !ok || id != "alice" {
		t.Errorf("Verify(alice) = (%q, %v), want (alice, true)", id, ok)
	}

	id, ok = a.Verify(tokBob)
	if !ok || id != "bob" {
		t.Errorf("Verify(bob) = (%q, %v), want (bob, true)", id, ok)
	}
}

func TestVerify_RejectsUnregisteredToken(t *testing.T) {
	a, err := NewAuthenticator([]config.Operator{
		makeOperator("alice", "alice-token-0123456789abcdefghijklmnopqrstuvwxyz"),
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	if id, ok := a.Verify("unknown-token-0123456789abcdefghijklmnopqrstuvwxyz"); ok || id != "" {
		t.Errorf("Verify(unknown) = (%q, %v), want ('', false)", id, ok)
	}
}

func TestVerify_RejectsShortTokenEvenIfHashRegistered(t *testing.T) {
	shortToken := strings.Repeat("a", 31)
	a, err := NewAuthenticator([]config.Operator{
		makeOperator("alice", shortToken),
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}

	if id, ok := a.Verify(shortToken); ok || id != "" {
		t.Errorf("Verify(31-char token) = (%q, %v), want ('', false)", id, ok)
	}

	exactMin := strings.Repeat("b", 32)
	a2, err := NewAuthenticator([]config.Operator{
		makeOperator("bob", exactMin),
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	if id, ok := a2.Verify(exactMin); !ok || id != "bob" {
		t.Errorf("Verify(32-char token) = (%q, %v), want (bob, true)", id, ok)
	}
}

func TestOperatorContext(t *testing.T) {
	ctx := context.Background()
	if id, ok := OperatorID(ctx); ok || id != "" {
		t.Fatalf("empty context returned (%q, %v)", id, ok)
	}

	ctx = WithOperator(ctx, "alice")
	if id, ok := OperatorID(ctx); !ok || id != "alice" {
		t.Fatalf("WithOperator returned (%q, %v), want (alice, true)", id, ok)
	}
}

func TestGenerateToken(t *testing.T) {
	token, hashHex, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	if len(token) < 43 {
		t.Errorf("token length = %d, want >= 43", len(token))
	}
	sum := sha256.Sum256([]byte(token))
	if hashHex != hex.EncodeToString(sum[:]) {
		t.Errorf("hash mismatch: got %q", hashHex)
	}
}
