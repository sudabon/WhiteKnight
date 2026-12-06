// Package plan generates, hashes, renders, persists, and regenerates
// verification plans for investigation candidates without ever sending
// active HTTP requests or invoking an LLM.
package plan

import (
	"context"

	"github.com/google/uuid"
)

// ScopeChecker performs a passive, DNS-free scope check for a URL against a
// project's allowlist and internal-address rules. Implementations must never
// perform name resolution, send requests, or write audit events.
//
// In production, cmd/server adapts *transport.Gate.Precheck to this interface
// so internal/plan never imports internal/transport.
type ScopeChecker interface {
	Precheck(ctx context.Context, projectID uuid.UUID, rawURL string) (allowed bool, reason string, err error)
}

// ScopeCheckerFunc adapts a function to ScopeChecker.
type ScopeCheckerFunc func(ctx context.Context, projectID uuid.UUID, rawURL string) (allowed bool, reason string, err error)

// Precheck calls f(ctx, projectID, rawURL).
func (f ScopeCheckerFunc) Precheck(ctx context.Context, projectID uuid.UUID, rawURL string) (bool, string, error) {
	return f(ctx, projectID, rawURL)
}
