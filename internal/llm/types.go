package llm

import (
	"context"
	"errors"

	"github.com/google/uuid"
)

// Stage is the engine stage that consumes the tokens of a call. Callers set it
// explicitly; it is not derived from the project state.
type Stage string

// The stages that use the LLM in Phase 1.
const (
	StageInvestigating Stage = "investigating"
	StageVerifying     Stage = "verifying"
	StageReporting     Stage = "reporting"
)

// Stages returns every stage in reporting order.
func Stages() []Stage {
	return []Stage{StageInvestigating, StageVerifying, StageReporting}
}

// Valid reports whether s is a defined stage.
func (s Stage) Valid() bool {
	switch s {
	case StageInvestigating, StageVerifying, StageReporting:
		return true
	}
	return false
}

// Role is the author of a chat message.
type Role string

// Accepted message roles.
const (
	RoleSystem    Role = "system"
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
)

func (r Role) valid() bool {
	return r == RoleSystem || r == RoleUser || r == RoleAssistant
}

// Message is one chat message.
type Message struct {
	Role    Role
	Content string
}

// Request is one LLM call.
type Request struct {
	// ProjectID is the project the call is made for. It must exist.
	ProjectID uuid.UUID
	// Stage is the stage the tokens are accounted to.
	Stage Stage
	// Purpose identifies the use (for example normalize.auth_inference):
	// a lowercase letter followed by up to 63 of [a-z0-9_.-].
	Purpose string
	// Messages is the conversation; at least one message is required.
	Messages []Message
	// MaxOutputTokens limits the output; 0 uses the configured maximum, and a
	// larger value is clamped to it.
	MaxOutputTokens int
	// Temperature is sent only when non-nil.
	Temperature *float64
}

// TokenSource tells whether token counts came from the LLM or were estimated.
type TokenSource string

// Token count sources.
const (
	TokenSourceReported  TokenSource = "reported"
	TokenSourceEstimated TokenSource = "estimated"
)

// Usage is the token accounting of one call.
type Usage struct {
	InputTokens  int64
	OutputTokens int64
	Source       TokenSource
}

// Response is a successful, metered LLM answer. Treat Content as untrusted text.
type Response struct {
	Content       string
	FinishReason  string
	ResponseModel string
	Usage         Usage
}

// Gateway is the only way to call the LLM. Every failure is an *Error whose
// kind can be tested with errors.Is against the Err* sentinels.
type Gateway interface {
	Complete(ctx context.Context, req Request) (Response, error)
}

// Kind classifies a failed call.
type Kind string

// Failure kinds.
const (
	KindUnavailable     Kind = "unavailable"
	KindInvalidRequest  Kind = "invalid_request"
	KindMaskingFailed   Kind = "masking_failed"
	KindTimeout         Kind = "timeout"
	KindUpstreamError   Kind = "upstream_error"
	KindInvalidResponse Kind = "invalid_response"
	KindCanceled        Kind = "canceled"
	KindMeteringFailed  Kind = "metering_failed"
)

// Sentinels matched by errors.Is for each failure kind.
var (
	ErrUnavailable     = errors.New("llm: unavailable")
	ErrInvalidRequest  = errors.New("llm: invalid_request")
	ErrMaskingFailed   = errors.New("llm: masking_failed")
	ErrTimeout         = errors.New("llm: timeout")
	ErrUpstreamError   = errors.New("llm: upstream_error")
	ErrInvalidResponse = errors.New("llm: invalid_response")
	ErrCanceled        = errors.New("llm: canceled")
	ErrMeteringFailed  = errors.New("llm: metering_failed")
)

var kindSentinels = map[Kind]error{
	KindUnavailable:     ErrUnavailable,
	KindInvalidRequest:  ErrInvalidRequest,
	KindMaskingFailed:   ErrMaskingFailed,
	KindTimeout:         ErrTimeout,
	KindUpstreamError:   ErrUpstreamError,
	KindInvalidResponse: ErrInvalidResponse,
	KindCanceled:        ErrCanceled,
	KindMeteringFailed:  ErrMeteringFailed,
}

// Error is a classified gateway failure. Its text never contains prompt or
// response content or the API key.
type Error struct {
	Kind    Kind
	Message string
	Err     error
}

func newError(kind Kind, message string, cause error) *Error {
	return &Error{Kind: kind, Message: message, Err: cause}
}

// Error implements error.
func (e *Error) Error() string {
	msg := "llm " + string(e.Kind)
	if e.Message != "" {
		msg += ": " + e.Message
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// Unwrap returns the underlying cause.
func (e *Error) Unwrap() error {
	return e.Err
}

// Is matches the sentinel of e's kind.
func (e *Error) Is(target error) bool {
	s, ok := kindSentinels[e.Kind]
	return ok && s == target
}

// KindOf returns the failure kind of err, or "" when err is not an *Error.
func KindOf(err error) Kind {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Kind
	}
	return ""
}
