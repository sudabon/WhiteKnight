// Package transport is the single exit for active HTTP requests to diagnosis
// targets (the Scope Gate). Every request is checked against the project's
// allowlist and internal-address rules before any name resolution or
// connection, pinned to the checked IP addresses, rate limited, and audited.
package transport

import (
	"errors"
	"fmt"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/audit"
)

// Scope decision reason codes.
const (
	ReasonHostNotAllowed         = audit.ReasonHostNotAllowed
	ReasonSchemeNotAllowed       = audit.ReasonSchemeNotAllowed
	ReasonInvalidURL             = audit.ReasonInvalidURL
	ReasonInternalAddressBlocked = audit.ReasonInternalAddressBlocked
	ReasonResolutionFailed       = audit.ReasonResolutionFailed
)

var (
	// ErrOutOfScope is satisfied by every scope rejection (*ScopeError).
	ErrOutOfScope = errors.New("transport: request is out of scope")
	// ErrResolution indicates the destination host could not be resolved. It is
	// distinct from ErrOutOfScope.
	ErrResolution = errors.New("transport: name resolution failed")
	// ErrTimeout indicates an attempt exceeded the project's request timeout.
	ErrTimeout = errors.New("transport: request timed out")
	// ErrTooManyRedirects indicates the redirect hop limit was exceeded.
	ErrTooManyRedirects = errors.New("transport: too many redirects")
)

// ScopeError describes why a request was rejected before being sent.
type ScopeError struct {
	Reason string
	Host   string
}

func (e *ScopeError) Error() string {
	return fmt.Sprintf("transport: out of scope (%s): host %q", e.Reason, e.Host)
}

// Is reports whether target is ErrOutOfScope.
func (e *ScopeError) Is(target error) bool {
	return target == ErrOutOfScope
}

// resolutionError wraps a name resolution failure without exposing request URLs.
type resolutionError struct {
	host string
	err  error
}

func (e *resolutionError) Error() string {
	return fmt.Sprintf("transport: resolve %q: %v", e.host, e.err)
}

func (e *resolutionError) Is(target error) bool { return target == ErrResolution }

func (e *resolutionError) Unwrap() error { return e.err }

// HTTPError maps an out-of-scope error to the API's 403 out_of_scope error. It
// returns nil for any other error.
func HTTPError(err error) *apierr.Error {
	var se *ScopeError
	if errors.As(err, &se) {
		return apierr.OutOfScope(fmt.Sprintf("request to host %q is outside the project scope (%s)", se.Host, se.Reason))
	}
	if errors.Is(err, ErrOutOfScope) {
		return apierr.OutOfScope("request is outside the project scope")
	}
	return nil
}
