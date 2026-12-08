// Package audit persists the append-only audit trail: every active request,
// scope decision, approval, tool invocation, state transition, and
// authentication context change. Details are masked and then encrypted at rest.
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"time"

	"github.com/google/uuid"
)

// EventType is one of the six audit event types.
type EventType string

const (
	TypeHTTPExchange      EventType = "http_exchange"
	TypeScopeDecision     EventType = "scope_decision"
	TypeApproval          EventType = "approval"
	TypeToolInvocation    EventType = "tool_invocation"
	TypeStateTransition   EventType = "state_transition"
	TypeAuthContextChange EventType = "auth_context_change"
)

// AllTypes lists every accepted event type.
var AllTypes = []EventType{
	TypeHTTPExchange,
	TypeScopeDecision,
	TypeApproval,
	TypeToolInvocation,
	TypeStateTransition,
	TypeAuthContextChange,
}

// Valid reports whether t is one of the six defined event types.
func (t EventType) Valid() bool {
	return slices.Contains(AllTypes, t)
}

// ErrInvalidEvent indicates that a record request failed validation. Errors
// returned by the Recorder also satisfy errors.Is(err, ErrRecordFailed).
var ErrInvalidEvent = errors.New("audit: invalid event")

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidEvent, fmt.Sprintf(format, args...))
}

// ActorKind distinguishes operator-initiated from engine-initiated events.
type ActorKind string

const (
	ActorOperator ActorKind = "operator"
	ActorSystem   ActorKind = "system"
)

// Actor is the subject that caused an event.
type Actor struct {
	Kind ActorKind `json:"kind"`
	ID   string    `json:"id,omitempty"`
}

// Operator returns an operator actor with the given operator ID.
func Operator(id string) Actor {
	return Actor{Kind: ActorOperator, ID: id}
}

// System returns the engine actor.
func System() Actor {
	return Actor{Kind: ActorSystem}
}

// Validate checks that the actor is a well-formed operator or system actor.
func (a Actor) Validate() error {
	switch a.Kind {
	case ActorOperator:
		if a.ID == "" {
			return invalidf("operator actor requires an id")
		}
	case ActorSystem:
		if a.ID != "" {
			return invalidf("system actor must not have an id")
		}
	case "":
		return invalidf("actor is required")
	default:
		return invalidf("unknown actor kind %q", a.Kind)
	}
	return nil
}

// Event is a single audit event before persistence. Summary holds non-secret,
// filterable fields; Detail holds masked details that are encrypted at rest.
type Event struct {
	ID         uuid.UUID
	ProjectID  uuid.UUID
	Type       EventType
	OccurredAt time.Time
	Actor      Actor
	Summary    map[string]any
	Detail     map[string]any
}

// Validate checks the common fields shared by every event type.
func (e Event) Validate() error {
	if e.ID == uuid.Nil {
		return invalidf("id is required")
	}
	if e.ProjectID == uuid.Nil {
		return invalidf("project_id is required")
	}
	if !e.Type.Valid() {
		return invalidf("unknown event type %q", e.Type)
	}
	if e.OccurredAt.IsZero() {
		return invalidf("occurred_at is required")
	}
	if err := e.Actor.Validate(); err != nil {
		return err
	}
	if e.Summary == nil {
		return invalidf("summary is required")
	}
	if e.Detail == nil {
		return invalidf("detail is required")
	}
	return nil
}

// Scope decision reason codes recorded in scope_decision summaries.
const (
	ReasonHostNotAllowed         = "host_not_allowed"
	ReasonSchemeNotAllowed       = "scheme_not_allowed"
	ReasonInvalidURL             = "invalid_url"
	ReasonInternalAddressBlocked = "internal_address_blocked"
	ReasonResolutionFailed       = "resolution_failed"
	ReasonOutsideApprovedPlan    = "outside_approved_plan"
)

var scopeReasons = []string{
	ReasonHostNotAllowed,
	ReasonSchemeNotAllowed,
	ReasonInvalidURL,
	ReasonInternalAddressBlocked,
	ReasonResolutionFailed,
	ReasonOutsideApprovedPlan,
}

// IPMatch records which allowed internal CIDR permitted a resolved address.
type IPMatch struct {
	IP   string `json:"ip"`
	CIDR string `json:"cidr"`
}

// ScopeDecisionInput describes a scope_decision event.
type ScopeDecisionInput struct {
	ProjectID    uuid.UUID
	Actor        Actor
	Allowed      bool
	Reason       string // required when denied, empty when allowed
	Method       string
	Host         string
	Hop          int // 1 for the original request
	Attempt      int // 1 for the first attempt
	URL          string
	ResolvedIPs  []string
	PinnedIPs    []string
	MatchedEntry string
	MatchedCIDRs []IPMatch
	CandidateID  string // optional; set for outside_approved_plan rejections
	AuthCtx      string // optional; set for outside_approved_plan rejections
}

func (in ScopeDecisionInput) validate() error {
	if in.Allowed && in.Reason != "" {
		return invalidf("allowed scope decision must not have a reason")
	}
	if !in.Allowed && !slices.Contains(scopeReasons, in.Reason) {
		return invalidf("denied scope decision requires a known reason, got %q", in.Reason)
	}
	if in.Method == "" {
		return invalidf("method is required")
	}
	if in.Reason == ReasonOutsideApprovedPlan {
		if in.Hop < 0 || in.Attempt < 1 {
			return invalidf("hop must be non-negative and attempt must be positive")
		}
	} else if in.Hop < 1 || in.Attempt < 1 {
		return invalidf("hop and attempt must be positive")
	}
	return nil
}

// ExchangeRequest is the request side of an http_exchange.
type ExchangeRequest struct {
	Method        string
	URL           string
	Header        http.Header
	Body          []byte
	BodyTruncated bool
}

// ExchangeResponse is the response side of an http_exchange.
type ExchangeResponse struct {
	Status        int
	Header        http.Header
	Body          []byte
	BodyTruncated bool
}

// Exchange error kinds recorded when no complete response was received.
const (
	ErrorKindTimeout         = "timeout"
	ErrorKindConnectionError = "connection_error"
	ErrorKindCancelled       = "cancelled"
)

// ExchangeInput describes an http_exchange event (one send attempt).
type ExchangeInput struct {
	ProjectID       uuid.UUID
	Actor           Actor
	ScopeDecisionID uuid.UUID
	Hop             int
	Attempt         int
	Duration        time.Duration
	ErrorKind       string // empty when a complete response was received
	Request         ExchangeRequest
	Response        *ExchangeResponse
}

func (in ExchangeInput) validate() error {
	if in.ScopeDecisionID == uuid.Nil {
		return invalidf("scope_decision_id is required")
	}
	if in.Request.Method == "" || in.Request.URL == "" {
		return invalidf("request method and url are required")
	}
	if in.Hop < 1 || in.Attempt < 1 {
		return invalidf("hop and attempt must be positive")
	}
	if in.Response == nil && in.ErrorKind == "" {
		return invalidf("an exchange without a response requires an error kind")
	}
	return nil
}

// ApprovalOperation is granted (approval) or invalidated (approval voided by plan regeneration).
type ApprovalOperation string

const (
	ApprovalGranted     ApprovalOperation = "granted"
	ApprovalInvalidated ApprovalOperation = "invalidated"
)

// ApprovalCandidate is one approved (or invalidated) verification candidate.
type ApprovalCandidate struct {
	ID                   string  `json:"id"`
	PlanHash             string  `json:"plan_hash"`
	NewPlanHash          *string `json:"new_plan_hash,omitempty"`
	Via                  string  `json:"via,omitempty"`
	Destructive          bool    `json:"destructive"`
	DestructiveConfirmed bool    `json:"destructive_confirmed"`
}

// ApprovalTrigger describes what caused an approval invalidation event.
type ApprovalTrigger struct {
	AuthContext string `json:"auth_context"`
	Operation   string `json:"operation"`
}

// ApprovalInput describes an approval event. The actor must be an operator.
type ApprovalInput struct {
	ProjectID             uuid.UUID
	Actor                 Actor
	Operation             ApprovalOperation
	Candidates            []ApprovalCandidate
	RequestedCandidateIDs []string
	Classes               []string
	Reason                string
	Trigger               *ApprovalTrigger
}

func (in ApprovalInput) validate() error {
	if in.Actor.Kind != ActorOperator {
		return invalidf("approval actor must be an operator")
	}
	if in.Operation != ApprovalGranted && in.Operation != ApprovalInvalidated {
		return invalidf("unknown approval operation %q", in.Operation)
	}
	if len(in.Candidates) == 0 && len(in.Classes) == 0 {
		return invalidf("approval requires candidates or classes")
	}
	for i, c := range in.Candidates {
		if c.ID == "" || c.PlanHash == "" {
			return invalidf("candidate %d requires id and plan_hash", i)
		}
	}
	if slices.Contains(in.Classes, "") {
		return invalidf("approval classes must not be empty")
	}
	return nil
}

// AuthContextOperation is the kind of change to an authentication context.
type AuthContextOperation string

const (
	AuthContextCreated AuthContextOperation = "created"
	AuthContextUpdated AuthContextOperation = "updated"
	AuthContextDeleted AuthContextOperation = "deleted"
)

// AuthContextChangeInput describes an auth_context_change event. It
// intentionally has no field that could carry a credential value.
type AuthContextChangeInput struct {
	ProjectID   uuid.UUID
	Actor       Actor
	Operation   AuthContextOperation
	ContextName string
	ContextKind string // for example "bearer"
}

func (in AuthContextChangeInput) validate() error {
	if in.Actor.Kind != ActorOperator {
		return invalidf("auth context change actor must be an operator")
	}
	switch in.Operation {
	case AuthContextCreated, AuthContextUpdated, AuthContextDeleted:
	default:
		return invalidf("unknown auth context operation %q", in.Operation)
	}
	if in.ContextName == "" || in.ContextKind == "" {
		return invalidf("context name and kind are required")
	}
	return nil
}

// ToolStartedInput describes the tool_invocation event recorded before a tool starts.
type ToolStartedInput struct {
	ProjectID    uuid.UUID
	Actor        Actor
	InvocationID string
	Tool         string
	Args         []string
	WorkDir      string
	// Attributes holds optional flat, non-secret attributes (string, number, or bool values).
	Attributes map[string]any
}

func (in ToolStartedInput) validate() error {
	if in.InvocationID == "" || in.Tool == "" {
		return invalidf("invocation id and tool are required")
	}
	return validateAttributes(in.Attributes)
}

// ToolFinishedInput describes the tool_invocation event recorded after a tool exits.
type ToolFinishedInput struct {
	ProjectID    uuid.UUID
	Actor        Actor
	InvocationID string
	Tool         string
	ExitCode     int
	Duration     time.Duration
	TimedOut     bool
	Killed       bool
	Attributes   map[string]any
}

func (in ToolFinishedInput) validate() error {
	if in.InvocationID == "" || in.Tool == "" {
		return invalidf("invocation id and tool are required")
	}
	return validateAttributes(in.Attributes)
}

func validateAttributes(attrs map[string]any) error {
	for k, v := range attrs {
		if k == "" {
			return invalidf("attribute names must not be empty")
		}
		switch x := v.(type) {
		case string, bool,
			int, int8, int16, int32, int64,
			uint, uint8, uint16, uint32, uint64:
		case float32:
			if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) {
				return invalidf("attribute %q must be a finite number", k)
			}
		case float64:
			if math.IsNaN(x) || math.IsInf(x, 0) {
				return invalidf("attribute %q must be a finite number", k)
			}
		case json.Number:
		default:
			return invalidf("attribute %q must be a string, number, or bool, got %T", k, v)
		}
	}
	return nil
}

// StateTransitionInput describes a state_transition event.
type StateTransitionInput struct {
	ProjectID      uuid.UUID
	Actor          Actor
	OccurredAt     time.Time // optional; defaults to the recorder clock
	From           string    // empty for project creation
	To             string
	Reason         string // required for transitions to failed and cancelled
	FailureCode    string
	FailureMessage string
}

func (in StateTransitionInput) validate() error {
	if in.To == "" {
		return invalidf("transition target state is required")
	}
	if (in.To == "failed" || in.To == "cancelled") && in.Reason == "" {
		return invalidf("transition to %s requires a reason", in.To)
	}
	return nil
}
