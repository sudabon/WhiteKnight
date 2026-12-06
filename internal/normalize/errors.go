package normalize

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Codes of errors caused by the input document. Every other failure (for
// example cancellation) is not an *Error.
const (
	CodeParseError         = "openapi_parse_error"
	CodeUnsupportedVersion = "openapi_unsupported_version"
	CodeInvalidStructure   = "openapi_invalid_structure"
	CodeLimitExceeded      = "openapi_limit_exceeded"
	CodeNoEndpoints        = "openapi_no_endpoints"
)

// Warning codes recorded in the model.
const (
	WarnExternalRefUnresolved   = "external_ref_unresolved"
	WarnRefUnresolved           = "ref_unresolved"
	WarnSecuritySchemeInvalid   = "security_scheme_invalid"
	WarnSecuritySchemeUndefined = "security_scheme_undefined"
	WarnSchemaTruncated         = "schema_truncated"
	WarnDuplicatePathTemplate   = "duplicate_path_template"
	WarnPathParamUndeclared     = "path_param_undeclared"
	WarnUnsupportedMediaType    = "unsupported_media_type"
	WarnLLMInferenceTruncated   = "llm_inference_truncated"
	WarnLLMOutputRejected       = "llm_output_rejected"
	WarnLLMUnavailable          = "llm_unavailable"
)

// maxFragmentChars bounds the document text quoted in a message.
const maxFragmentChars = 200

// Error is a normalization failure caused by the input document.
type Error struct {
	// Code is one of the Code* constants.
	Code    string
	Message string
	// Location is a JSON Pointer prefixed with "#", "line:<n>", or empty.
	Location string
}

// Error returns "<code>: <message>" followed by " (at <location>)" when the
// location is known, always on one line.
func (e *Error) Error() string {
	s := e.Code + ": " + oneLine(e.Message)
	if e.Location != "" {
		s += " (at " + oneLine(e.Location) + ")"
	}
	return s
}

// IsInputError reports whether err is caused by the input document, as
// opposed to cancellation or another failure of the caller's environment.
func IsInputError(err error) bool {
	e, ok := errors.AsType[*Error](err)
	if !ok {
		return false
	}
	switch e.Code {
	case CodeParseError, CodeUnsupportedVersion, CodeInvalidStructure, CodeLimitExceeded, CodeNoEndpoints:
		return true
	}
	return false
}

func newError(code, location, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...), Location: location}
}

// oneLine replaces line breaks and tabs with spaces.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\r', '\t', '\v', '\f', '\u0085', ' ', ' ':
			return ' '
		}
		return r
	}, s)
}

// fragment returns document text fit for a message: on one line and at most
// maxFragmentChars characters, with "..." marking a cut.
func fragment(s string) string {
	s = oneLine(strings.ToValidUTF8(s, "�"))
	if utf8.RuneCountInString(s) <= maxFragmentChars {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxFragmentChars-3]) + "..."
}

// quote returns the fragment of s in double quotes.
func quote(s string) string {
	return `"` + fragment(s) + `"`
}
