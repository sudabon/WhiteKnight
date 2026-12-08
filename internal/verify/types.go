package verify

import (
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/project"
)

// JobKindVerify is the background job kind for dynamic verification.
const JobKindVerify = "verify"

// Internal constants fixed by Design D13.
const (
	MaxEvidenceBodyBytes = 64 << 10 // 64 KiB
	VerifyGracePeriod    = 5 * time.Second
	MaxLLMNoteRunes      = 2000
	DecryptionFailed     = "decryption_failed"
)

// API error codes introduced by dynamic-verification (Design D2).
const (
	CodeNoApprovedCandidates  = "no_approved_candidates"
	CodePlanIntegrityMismatch = "plan_integrity_mismatch"
)

// Job failure codes returned via jobs.Failure (Design D3/D5/D7).
const (
	FailurePlanIntegrityMismatch  = "plan_integrity_mismatch"
	FailureCredentialsUnavailable = "credentials_unavailable"
	FailureAuditUnavailable       = "audit_unavailable"
	FailurePersistFailed          = "finding_persist_failed"
)

// Finding reason codes assigned by dynamic verification (Design D8).
const (
	ReasonCheckUnavailable  = "check_unavailable"
	ReasonVerifyTimeout     = "verify_timeout"
	ReasonVerifyError       = "verify_error"
	ReasonContractViolation = "contract_violation"
)

// Evidence exchange error kinds (Design D8).
const (
	ErrorKindOutsideApprovedPlan = "outside_approved_plan"
	ErrorKindOutOfScope          = "out_of_scope"
	ErrorKindTimeout             = "timeout"
	ErrorKindConnectionError     = "connection_error"
	ErrorKindCancelled           = "cancelled"
	ErrorKindSendError           = "send_error"
)

// Verification item statuses.
const (
	ItemStatusPending = "pending"
	ItemStatusDone    = "done"
)

var (
	// ErrRunNotFound indicates no verification run exists for the requested ID/project.
	ErrRunNotFound = errors.New("verify: run not found")
	// ErrFindingNotFound indicates the requested finding does not exist in the project.
	ErrFindingNotFound = errors.New("verify: finding not found")
)

// Run represents a verification_runs row.
type Run struct {
	ID         uuid.UUID
	ProjectID  uuid.UUID
	StartedBy  string
	StartedAt  time.Time
	FinishedAt *time.Time
}

// Item represents a verification_items snapshot row.
type Item struct {
	RunID            uuid.UUID
	CandidateID      string
	Ord              int
	Class            model.VulnClass
	ApprovedPlanHash string
	Status           string
}

// SourceRef identifies a source code location.
type SourceRef struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

// LLMNote holds an advisory LLM annotation attached only to inconclusive findings.
type LLMNote struct {
	Origin string `json:"origin"`
	Text   string `json:"text"`
	Model  string `json:"model,omitempty"`
}

// Progress reports how many snapshotted candidates have finished verification.
type Progress struct {
	Total     int `json:"total"`
	Completed int `json:"completed"`
}

// Summary counts persisted findings by verdict.
type Summary struct {
	Vulnerable    int `json:"vulnerable"`
	NotVulnerable int `json:"not_vulnerable"`
	Inconclusive  int `json:"inconclusive"`
}

// ExchangeRequest is the masked HTTP request stored in finding_exchanges.
type ExchangeRequest struct {
	Method        string              `json:"method"`
	URL           string              `json:"url"`
	Headers       map[string][]string `json:"headers"`
	Body          string              `json:"body"`
	BodyEncoding  string              `json:"body_encoding"`
	BodyTruncated bool                `json:"body_truncated"`
}

// ExchangeResponse is the masked HTTP response stored in finding_exchanges.
type ExchangeResponse struct {
	Status        int                 `json:"status"`
	Headers       map[string][]string `json:"headers"`
	Body          string              `json:"body"`
	BodyEncoding  string              `json:"body_encoding"`
	BodyTruncated bool                `json:"body_truncated"`
}

// ExchangeRecord is the pre-persistence representation of one evidence exchange.
type ExchangeRecord struct {
	Seq               int
	PlanIndex         *int
	AuthCtx           string
	AuditExchangeID   *uuid.UUID
	Method            string
	URL               string
	RequestHeaders    http.Header
	RequestBody       []byte
	HasResponse       bool
	Status            int
	ResponseHeaders   http.Header
	ResponseBody      []byte
	ResponseTruncated bool
	ErrorKind         *string
	StartedAt         time.Time
	DurationMS        int64
	NetworkDurationMS *int64
}

// FindingRecord is the pre-persistence representation of one finding and its exchanges.
type FindingRecord struct {
	ID                uuid.UUID
	ProjectID         uuid.UUID
	RunID             uuid.UUID
	CandidateID       string
	Class             model.VulnClass
	EndpointID        string
	SourceRef         SourceRef
	TentativeSeverity model.Severity
	Destructive       bool
	Verdict           checks.Verdict
	ReasonCode        *string
	Reasoning         string
	LLMNote           *LLMNote
	PlanHash          string
	StartedAt         time.Time
	FinishedAt        time.Time
	Exchanges         []ExchangeRecord
}

// FindingView is the API representation of one finding in list and detail responses.
type FindingView struct {
	ID                string            `json:"id"`
	CandidateID       string            `json:"candidate_id"`
	Class             string            `json:"class"`
	EndpointID        string            `json:"endpoint_id"`
	SourceRef         SourceRef         `json:"source_ref"`
	TentativeSeverity string            `json:"tentative_severity"`
	Destructive       bool              `json:"destructive"`
	Verdict           string            `json:"verdict"`
	ReasonCode        *string           `json:"reason_code"`
	Reasoning         *string           `json:"reasoning"`
	LLMNote           *LLMNote          `json:"llm_note"`
	PlanHash          string            `json:"plan_hash"`
	ExchangeCount     int               `json:"exchange_count"`
	StartedAt         project.Timestamp `json:"started_at"`
	FinishedAt        project.Timestamp `json:"finished_at"`
	DetailError       string            `json:"detail_error,omitempty"`
}

// ExchangeView is the API representation of one evidence exchange in detail responses.
type ExchangeView struct {
	Seq               int               `json:"seq"`
	PlanIndex         *int              `json:"plan_index"`
	AuthCtx           string            `json:"auth_ctx"`
	AuditExchangeID   *string           `json:"audit_exchange_id"`
	Request           *ExchangeRequest  `json:"request"`
	Response          *ExchangeResponse `json:"response"`
	ErrorKind         *string           `json:"error_kind"`
	StartedAt         project.Timestamp `json:"started_at"`
	DurationMS        int64             `json:"duration_ms"`
	NetworkDurationMS *int64            `json:"network_duration_ms"`
	DetailError       string            `json:"detail_error,omitempty"`
}

// FindingDetailView is the API representation returned by GET /projects/{id}/findings/{finding_id}.
type FindingDetailView struct {
	FindingView
	Exchanges []ExchangeView `json:"exchanges"`
}
