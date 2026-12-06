package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/sudabon/whiteknight/internal/config"
)

const (
	// MinTokenLength is the minimum acceptable length of an operator bearer token.
	MinTokenLength = 32
	// GeneratedTokenBytes is the entropy size (256 bits) for generated operator tokens.
	GeneratedTokenBytes = 32
)

type operatorContextKey struct{}

// WithOperator returns a derived context carrying the authenticated operator ID.
func WithOperator(ctx context.Context, operatorID string) context.Context {
	return context.WithValue(ctx, operatorContextKey{}, operatorID)
}

// OperatorID retrieves the authenticated operator ID from ctx, if present.
func OperatorID(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(operatorContextKey{}).(string)
	if !ok || id == "" {
		return "", false
	}
	return id, true
}

// Authenticator verifies operator Bearer tokens against configured SHA-256 digests
// using constant-time comparison across all entries.
type Authenticator struct {
	operators []config.Operator
}

// NewAuthenticator creates an Authenticator from validated operator entries.
func NewAuthenticator(operators []config.Operator) (*Authenticator, error) {
	if len(operators) == 0 {
		return nil, errors.New("auth: at least one operator is required")
	}
	copied := make([]config.Operator, len(operators))
	copy(copied, operators)
	return &Authenticator{operators: copied}, nil
}

// Verify checks token against all configured operator hashes without early exit.
// Tokens shorter than MinTokenLength are rejected before hashing.
func (a *Authenticator) Verify(token string) (string, bool) {
	if a == nil || len(token) < MinTokenLength {
		return "", false
	}
	sum := sha256.Sum256([]byte(token))

	matched := 0
	var matchedID string
	for _, op := range a.operators {
		if subtle.ConstantTimeCompare(sum[:], op.TokenSHA256[:]) == 1 {
			matched = 1
			matchedID = op.ID
		}
	}
	if matched == 1 {
		return matchedID, true
	}
	return "", false
}

// ParseBearerHeader extracts the bearer token from an Authorization header value.
// The "Bearer" scheme is matched case-insensitively.
func ParseBearerHeader(header string) (string, bool) {
	parts := strings.Fields(header)
	if len(parts) != 2 {
		return "", false
	}
	if !strings.EqualFold(parts[0], "bearer") {
		return "", false
	}
	if parts[1] == "" {
		return "", false
	}
	return parts[1], true
}

// GenerateToken generates a 256-bit cryptographically random URL-safe token (43 chars)
// and its 64-character lowercase hexadecimal SHA-256 digest.
func GenerateToken() (token string, sha256Hex string, err error) {
	raw := make([]byte, GeneratedTokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("auth: generate random token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(sum[:]), nil
}
