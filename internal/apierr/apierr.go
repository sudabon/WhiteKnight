package apierr

import (
	"fmt"
	"net/http"
)

const (
	CodeUnauthorized        = "unauthorized"
	CodeOutOfScope          = "out_of_scope"
	CodeNotFound            = "not_found"
	CodeMethodNotAllowed    = "method_not_allowed"
	CodeInvalidState        = "invalid_state"
	CodeAlreadyExists       = "already_exists"
	CodeReportInProgress    = "report_in_progress"
	CodeInvalidRequest      = "invalid_request"
	CodeApprovalRejected    = "approval_rejected"
	CodeUnsupportedAuthKind = "unsupported_auth_kind"
	CodeInternalError       = "internal_error"
)

// Detail describes a single field-level validation error for 422 responses.
type Detail struct {
	Field  string `json:"field"`
	Reason string `json:"reason"`
}

// Error represents a structured API error serialized as {"error":{...}}.
type Error struct {
	Status  int      `json:"-"`
	Code    string   `json:"code"`
	Message string   `json:"message"`
	Details []Detail `json:"details,omitempty"`
}

// Response is the JSON envelope for all API error responses.
type Response struct {
	Error *Error `json:"error"`
}

// Error implements the error interface.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message)
}

// New constructs a custom API error.
func New(status int, code, message string, details ...Detail) *Error {
	return &Error{
		Status:  status,
		Code:    code,
		Message: message,
		Details: details,
	}
}

// Unauthorized returns a 401 unauthorized error.
func Unauthorized(message string) *Error {
	return New(http.StatusUnauthorized, CodeUnauthorized, message)
}

// OutOfScope returns a 403 out_of_scope error.
func OutOfScope(message string) *Error {
	return New(http.StatusForbidden, CodeOutOfScope, message)
}

// NotFound returns a 404 not_found error.
func NotFound(message string) *Error {
	return New(http.StatusNotFound, CodeNotFound, message)
}

// MethodNotAllowed returns a 405 method_not_allowed error.
func MethodNotAllowed(message string) *Error {
	return New(http.StatusMethodNotAllowed, CodeMethodNotAllowed, message)
}

// InvalidState returns a 409 invalid_state error.
func InvalidState(message string) *Error {
	return New(http.StatusConflict, CodeInvalidState, message)
}

// AlreadyExists returns a 409 already_exists error.
func AlreadyExists(message string) *Error {
	return New(http.StatusConflict, CodeAlreadyExists, message)
}

// ReportInProgress returns a 409 report_in_progress error.
func ReportInProgress(message string) *Error {
	return New(http.StatusConflict, CodeReportInProgress, message)
}

// InvalidRequest returns a 422 invalid_request error with optional field details.
func InvalidRequest(message string, details ...Detail) *Error {
	return New(http.StatusUnprocessableEntity, CodeInvalidRequest, message, details...)
}

// ApprovalRejected returns a 422 approval_rejected error with element-level details.
func ApprovalRejected(message string, details ...Detail) *Error {
	return New(http.StatusUnprocessableEntity, CodeApprovalRejected, message, details...)
}

// UnsupportedAuthKind returns a 422 unsupported_auth_kind error with optional field details.
func UnsupportedAuthKind(message string, details ...Detail) *Error {
	return New(http.StatusUnprocessableEntity, CodeUnsupportedAuthKind, message, details...)
}

// Internal returns a generic 500 internal_error response without exposing internals.
func Internal() *Error {
	return New(http.StatusInternalServerError, CodeInternalError, "internal server error")
}
