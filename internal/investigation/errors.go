// Package investigation orchestrates the passive investigation pipeline
// (normalization, static hotspot analysis, Check Propose, candidate validation
// and persistence, PostSteps) and exposes POST /projects/{id}/investigate.
package investigation

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sudabon/whiteknight/internal/normalize"
	"github.com/sudabon/whiteknight/internal/tools/semgrep"
)

// Machine-readable failure reason codes defined by the investigation-pipeline spec.
const (
	CodeOpenAPIInvalid            = "openapi_invalid"
	CodeNormalizationFailed       = "normalization_failed"
	CodeStaticAnalyzerUnavailable = "static_analyzer_unavailable"
	CodeStaticAnalysisFailed      = "static_analysis_failed"
	CodeStaticAnalysisTimeout     = "static_analysis_timeout"
	CodeCheckProposeFailed        = "check_propose_failed"
	CodePostStepFailed            = "post_step_failed"
	CodeInternalError             = "internal_error"
)

// Error is a typed pipeline error with a spec-defined machine-readable code
// and a sanitized human-readable message free of secrets and internal paths.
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
	return e.Code
}

// Unwrap returns the underlying error, if any.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Stage identifies which pipeline stage produced an error for failure mapping.
type Stage string

const (
	StageNormalize Stage = "normalize"
	StageStatic    Stage = "static"
	StagePropose   Stage = "propose"
	StagePostStep  Stage = "post_step"
	StageInternal  Stage = "internal"
)

// MapFailure classifies err from stage into a typed *Error with a sanitized message.
func MapFailure(stage Stage, err error, srcDir, workDir string) *Error {
	if err == nil {
		return nil
	}
	var existing *Error
	if errors.As(err, &existing) && existing != nil && existing.Code != "" {
		return &Error{
			Code:    existing.Code,
			Message: SanitizeMessage(existing.Message, srcDir, workDir),
			Err:     existing.Err,
		}
	}

	msg := SanitizeMessage(err.Error(), srcDir, workDir)

	switch stage {
	case StageNormalize:
		if normalize.IsInputError(err) {
			return &Error{Code: CodeOpenAPIInvalid, Message: msg, Err: err}
		}
		return &Error{Code: CodeNormalizationFailed, Message: msg, Err: err}
	case StageStatic:
		if code, ok := semgrep.CodeOf(err); ok {
			switch code {
			case semgrep.CodeAnalyzerUnavailable:
				return &Error{Code: CodeStaticAnalyzerUnavailable, Message: msg, Err: err}
			case semgrep.CodeAnalysisTimeout:
				return &Error{Code: CodeStaticAnalysisTimeout, Message: msg, Err: err}
			case semgrep.CodeAnalysisFailed:
				return &Error{Code: CodeStaticAnalysisFailed, Message: msg, Err: err}
			}
		}
		return &Error{Code: CodeStaticAnalysisFailed, Message: msg, Err: err}
	case StagePropose:
		return &Error{Code: CodeCheckProposeFailed, Message: msg, Err: err}
	case StagePostStep:
		return &Error{Code: CodePostStepFailed, Message: msg, Err: err}
	default:
		return &Error{Code: CodeInternalError, Message: msg, Err: err}
	}
}

// SanitizeMessage removes internal absolute paths (srcDir, workDir, temp dir)
// so failure explanations returned via GET /projects/{id} never leak host paths.
func SanitizeMessage(msg, srcDir, workDir string) string {
	s := msg
	if srcDir != "" {
		clean := filepath.Clean(srcDir)
		s = strings.ReplaceAll(s, clean, "<src>")
		if clean != srcDir {
			s = strings.ReplaceAll(s, srcDir, "<src>")
		}
	}
	if workDir != "" {
		clean := filepath.Clean(workDir)
		s = strings.ReplaceAll(s, clean, "<work>")
		if clean != workDir {
			s = strings.ReplaceAll(s, workDir, "<work>")
		}
	}
	if tmpDir := filepath.Clean(os.TempDir()); tmpDir != "" && tmpDir != "/" {
		s = strings.ReplaceAll(s, tmpDir, "<work>")
	}
	return strings.TrimSpace(s)
}
