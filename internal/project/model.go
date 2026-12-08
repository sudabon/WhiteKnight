package project

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

const rfc3339MillisLayout = "2006-01-02T15:04:05.000Z"

// Timestamp serializes as UTC RFC 3339 with millisecond precision.
type Timestamp time.Time

// MarshalJSON encodes Timestamp as a UTC RFC 3339 millisecond string.
func (t Timestamp) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Time(t).UTC().Format(rfc3339MillisLayout))
}

// UnmarshalJSON decodes a JSON RFC 3339 timestamp string into Timestamp.
func (t *Timestamp) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	parsed, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return err
	}
	*t = Timestamp(parsed.UTC())
	return nil
}

// Time returns the underlying time.Time in UTC.
func (t Timestamp) Time() time.Time {
	return time.Time(t).UTC()
}

// Failure holds the machine-readable code and human-readable message for a failed project.
type Failure struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Transition records a single state transition of a project.
type Transition struct {
	ID        int64     `json:"-"`
	ProjectID uuid.UUID `json:"-"`
	From      *State    `json:"from"`
	To        State     `json:"to"`
	At        Timestamp `json:"at"`
	Actor     string    `json:"actor"`
	// Reason explains why the transition happened. It is required for
	// transitions to failed (defaults to the failure code) and cancelled. It is
	// not part of the API representation; the audit trail records it.
	Reason string `json:"-"`
	// Failure carries the failure details of a transition to failed.
	Failure *Failure `json:"-"`
}

// Project is the full representation returned by POST /projects, GET /projects/{id}, and POST /projects/{id}/cancel.
type Project struct {
	ID                    uuid.UUID    `json:"id"`
	Name                  string       `json:"name"`
	StartURL              string       `json:"start_url"`
	AllowedAPIDomains     []string     `json:"allowed_api_domains"`
	AllowedInternalCIDRs  []string     `json:"allowed_internal_cidrs"`
	RateLimitRPS          float64      `json:"rate_limit_rps"`
	MaxConcurrency        int          `json:"max_concurrency"`
	RequestTimeoutSeconds int          `json:"request_timeout_seconds"`
	State                 State        `json:"state"`
	Failure               *Failure     `json:"failure"`
	CreatedBy             string       `json:"created_by"`
	CreatedAt             Timestamp    `json:"created_at"`
	UpdatedAt             Timestamp    `json:"updated_at"`
	StateChangedAt        Timestamp    `json:"state_changed_at"`
	Transitions           []Transition `json:"transitions"`
}

// ProjectSummary is the item representation returned by GET /projects.
type ProjectSummary struct {
	ID             uuid.UUID `json:"id"`
	Name           string    `json:"name"`
	State          State     `json:"state"`
	Failure        *Failure  `json:"failure"`
	CreatedBy      string    `json:"created_by"`
	CreatedAt      Timestamp `json:"created_at"`
	StateChangedAt Timestamp `json:"state_changed_at"`
}

// ListParams configures GET /projects filtering and keyset pagination.
type ListParams struct {
	State  *State
	Limit  int
	Cursor string
}

// ListResult is the paginated response of GET /projects.
type ListResult struct {
	Items      []ProjectSummary `json:"items"`
	NextCursor *string          `json:"next_cursor"`
}
