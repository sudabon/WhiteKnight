// Package semgrep executes the Semgrep CLI as an isolated subprocess with
// strict resource bounds, process-group cleanup, JSON output parsing, and
// fail-closed audit logging.
package semgrep

import (
	"errors"
	"fmt"
)

// Typed failure reason codes produced by the Semgrep adapter.
const (
	CodeAnalyzerUnavailable = "static_analyzer_unavailable"
	CodeAnalysisFailed      = "static_analysis_failed"
	CodeAnalysisTimeout     = "static_analysis_timeout"
)

// Error is a typed error carrying a machine-readable failure code.
type Error struct {
	Code    string
	Message string
	Err     error
}

// Error implements the error interface.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Code, e.Err)
	}
	return e.Code
}

// Unwrap returns the underlying error, if any.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// CodeOf extracts the typed failure code from err, if it wraps *Error.
func CodeOf(err error) (string, bool) {
	var se *Error
	if errors.As(err, &se) && se != nil && se.Code != "" {
		return se.Code, true
	}
	return "", false
}
