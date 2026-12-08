package plan

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/textproto"
	"slices"

	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
)

const hashEnvelopeVersion = 1

// CredBinding binds a non-anonymous authentication context name to its
// non-secret display headers as included in the plan hash and dry-run view.
type CredBinding struct {
	AuthCtx string          `json:"auth_ctx"`
	Headers []HeaderDisplay `json:"headers"`
}

type hashInput struct {
	V           int             `json:"v"`
	Plan        json.RawMessage `json:"plan"`
	Credentials []CredBinding   `json:"credentials"`
}

// CanonicalEnvelope builds the deterministic v:1 JSON envelope hashed by Hash.
// Only non-anonymous authentication contexts referenced by reqs are included in
// credentials, ordered by auth_ctx ascending and canonical header name ascending.
func CanonicalEnvelope(reqs []checks.PlannedRequest, creds []CredBinding) ([]byte, error) {
	canonPlan, err := checks.CanonicalPlan(reqs)
	if err != nil {
		return nil, fmt.Errorf("plan: canonicalize requests: %w", err)
	}

	used := make(map[string]struct{})
	for _, r := range reqs {
		if r.AuthCtx != "" && r.AuthCtx != authctx.AnonymousName {
			used[r.AuthCtx] = struct{}{}
		}
	}

	byName := make(map[string][]HeaderDisplay, len(creds))
	for _, cb := range creds {
		if cb.AuthCtx == "" || cb.AuthCtx == authctx.AnonymousName {
			continue
		}
		if _, exists := byName[cb.AuthCtx]; exists {
			return nil, fmt.Errorf("plan: duplicate credential binding for auth_ctx %q", cb.AuthCtx)
		}
		hdrs := make([]HeaderDisplay, 0, len(cb.Headers))
		for _, h := range cb.Headers {
			hdrs = append(hdrs, HeaderDisplay{
				Name:  textproto.CanonicalMIMEHeaderKey(h.Name),
				Value: h.Value,
			})
		}
		slices.SortFunc(hdrs, func(a, b HeaderDisplay) int {
			if c := cmp.Compare(a.Name, b.Name); c != 0 {
				return c
			}
			return cmp.Compare(a.Value, b.Value)
		})
		byName[cb.AuthCtx] = hdrs
	}

	normalizedCreds := make([]CredBinding, 0, len(used))
	for name := range used {
		hdrs, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("plan: missing credential binding for auth_ctx %q", name)
		}
		normalizedCreds = append(normalizedCreds, CredBinding{
			AuthCtx: name,
			Headers: hdrs,
		})
	}
	slices.SortFunc(normalizedCreds, func(a, b CredBinding) int {
		return cmp.Compare(a.AuthCtx, b.AuthCtx)
	})

	env := hashInput{
		V:           hashEnvelopeVersion,
		Plan:        json.RawMessage(canonPlan),
		Credentials: normalizedCreds,
	}
	encoded, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("plan: marshal hash envelope: %w", err)
	}
	return encoded, nil
}

// Hash computes the 64-character lowercase hexadecimal SHA-256 plan hash for
// reqs and creds using the v:1 canonical envelope.
func Hash(reqs []checks.PlannedRequest, creds []CredBinding) (string, error) {
	encoded, err := CanonicalEnvelope(reqs, creds)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}
