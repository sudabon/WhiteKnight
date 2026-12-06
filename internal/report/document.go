package report

import (
	"fmt"
	"net/http"

	"github.com/sudabon/whiteknight/internal/project"
)

// SchemaVersionV1 is the initial JSON report schema version.
const SchemaVersionV1 = "1.0"

// EngineVersion is embedded at build time via -ldflags -X.
var EngineVersion = "0.1.0-dev"

// Format identifies a supported report output format.
type Format string

const (
	FormatJSON     Format = "json"
	FormatMarkdown Format = "markdown"
	FormatHTML     Format = "html"
)

// AllFormats returns every supported report format in canonical order.
func AllFormats() []Format {
	return []Format{FormatJSON, FormatMarkdown, FormatHTML}
}

// Valid reports whether f is a defined report format.
func (f Format) Valid() bool {
	switch f {
	case FormatJSON, FormatMarkdown, FormatHTML:
		return true
	default:
		return false
	}
}

// Ext returns the file extension (without leading dot) for f.
func (f Format) Ext() string {
	switch f {
	case FormatJSON:
		return "json"
	case FormatMarkdown:
		return "md"
	case FormatHTML:
		return "html"
	default:
		return string(f)
	}
}

// ContentType returns the HTTP Content-Type header value for f.
func (f Format) ContentType() string {
	switch f {
	case FormatJSON:
		return "application/json; charset=utf-8"
	case FormatMarkdown:
		return "text/markdown; charset=utf-8"
	case FormatHTML:
		return "text/html; charset=utf-8"
	default:
		return "application/octet-stream"
	}
}

// Filename returns the download attachment filename for projectID and generation.
func (f Format) Filename(projectID string, generation int) string {
	return fmt.Sprintf("whiteknight-report-%s-g%d.%s", projectID, generation, f.Ext())
}

// Verdict string values emitted in reports.
const (
	VerdictVulnerable    = "vulnerable"
	VerdictInconclusive  = "inconclusive"
	VerdictNotVulnerable = "not_vulnerable"
)

// Qualitative severity ratings emitted in reports.
const (
	RatingNone     = "none"
	RatingLow      = "low"
	RatingMedium   = "medium"
	RatingHigh     = "high"
	RatingCritical = "critical"
)

// Severity basis identifiers.
const (
	SeverityBasisCVSSGuideline = "cvss_v3.1_guideline"
	SeverityBasisTentative     = "tentative"
)

// LLM remediation status values.
const (
	LLMStatusGenerated = "generated"
	LLMStatusDisabled  = "disabled"
	LLMStatusFailed    = "failed"
	LLMStatusSkipped   = "skipped"
)

// Unverified candidate reason categories.
const (
	UnverifiedNotPlannable  = "not_plannable"
	UnverifiedNotApprovable = "not_approvable"
	UnverifiedNotApproved   = "not_approved"
)

// Body encoding identifiers.
const (
	BodyEncodingUTF8   = "utf8"
	BodyEncodingBase64 = "base64"
)

// EvidenceErrorDecryptionFailed marks a finding whose stored evidence could not be decrypted.
const EvidenceErrorDecryptionFailed = "decryption_failed"

// MaxCoverageWarnings is the fixed upper bound on listed investigation warnings.
const MaxCoverageWarnings = 1000

// Document is the single intermediate representation rendered into JSON,
// Markdown, and HTML. Every ordering decision is finalized before rendering.
type Document struct {
	SchemaVersion        string            `json:"schema_version"`
	Generation           int               `json:"generation"`
	GeneratedAt          project.Timestamp `json:"generated_at"`
	GeneratedBy          string            `json:"generated_by"`
	EngineVersion        string            `json:"engine_version"`
	Project              ProjectOverview   `json:"project"`
	Summary              Summary           `json:"summary"`
	Findings             []Finding         `json:"findings"`
	InconclusiveFindings []Finding         `json:"inconclusive_findings"`
	Coverage             Coverage          `json:"coverage"`
	Placeholders         []Placeholder     `json:"placeholders"`
	Notices              []string          `json:"notices"`
}

// ProjectOverview summarizes project metadata and verification timing.
type ProjectOverview struct {
	ID                     string             `json:"id"`
	Name                   string             `json:"name"`
	StartURL               string             `json:"start_url"`
	AllowedAPIDomains      []string           `json:"allowed_api_domains"`
	VerificationStartedAt  *project.Timestamp `json:"verification_started_at"`
	VerificationFinishedAt *project.Timestamp `json:"verification_finished_at"`
}

// Counts holds per-verdict finding counts stored in metadata and API responses.
type Counts struct {
	Vulnerable    int `json:"vulnerable"`
	Inconclusive  int `json:"inconclusive"`
	NotVulnerable int `json:"not_vulnerable"`
}

// Summary aggregates finding counts by verdict, class, and severity.
type Summary struct {
	Vulnerable    int            `json:"vulnerable"`
	Inconclusive  int            `json:"inconclusive"`
	NotVulnerable int            `json:"not_vulnerable"`
	ByClass       []ClassSummary `json:"by_class"`
	BySeverity    SeverityCounts `json:"by_severity"`
}

// Counts returns the top-level verdict counts from s.
func (s Summary) Counts() Counts {
	return Counts{
		Vulnerable:    s.Vulnerable,
		Inconclusive:  s.Inconclusive,
		NotVulnerable: s.NotVulnerable,
	}
}

// ClassSummary holds per-verdict counts for one vulnerability class.
type ClassSummary struct {
	Class         string `json:"class"`
	Vulnerable    int    `json:"vulnerable"`
	Inconclusive  int    `json:"inconclusive"`
	NotVulnerable int    `json:"not_vulnerable"`
}

// SeverityCounts holds counts of vulnerable findings by qualitative rating.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	None     int `json:"none"`
}

// Finding represents one vulnerable or inconclusive finding in a report.
type Finding struct {
	CandidateID        string              `json:"candidate_id"`
	Verdict            string              `json:"verdict"`
	Class              string              `json:"class"`
	ClassName          string              `json:"class_name"`
	Severity           Severity            `json:"severity"`
	Endpoint           Endpoint            `json:"endpoint"`
	Source             *SourceLocation     `json:"source"`
	Handler            *SourceLocation     `json:"handler"`
	Rationale          string              `json:"rationale"`
	Reasoning          string              `json:"reasoning"`
	InconclusiveReason *InconclusiveReason `json:"inconclusive_reason"`
	VerificationNote   *VerificationNote   `json:"verification_note"`
	Evidence           Evidence            `json:"evidence"`
	Reproduction       []ReproductionStep  `json:"reproduction"`
	Remediation        Remediation         `json:"remediation"`
}

// Severity captures a finding's qualitative rating and optional CVSS v3.1 guideline.
type Severity struct {
	Rating string `json:"rating"`
	Basis  string `json:"basis"`
	CVSS   *CVSS  `json:"cvss"`
	Note   string `json:"note"`
}

// CVSS holds a CVSS v3.1 base metric vector and score.
type CVSS struct {
	Version   string  `json:"version"`
	Vector    string  `json:"vector"`
	BaseScore float64 `json:"base_score"`
}

// Endpoint identifies the API operation targeted by a finding.
type Endpoint struct {
	ID     string `json:"id"`
	Method string `json:"method"`
	Path   string `json:"path"`
}

// SourceLocation identifies a project-relative source file and 1-based line number.
type SourceLocation struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

// InconclusiveReason explains why verification remained inconclusive.
type InconclusiveReason struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// VerificationNote holds an advisory LLM note attached during dynamic verification.
type VerificationNote struct {
	Origin     string `json:"origin"`
	Text       string `json:"text"`
	Model      string `json:"model,omitempty"`
	Disclaimer string `json:"disclaimer"`
}

// Evidence holds the masked HTTP exchanges for a finding or an availability error.
type Evidence struct {
	Available bool       `json:"available"`
	Error     *string    `json:"error"`
	Exchanges []Exchange `json:"exchanges"`
}

// Exchange represents one recorded HTTP request/response pair.
type Exchange struct {
	Seq          int               `json:"seq"`
	AuthContext  string            `json:"auth_context"`
	PlanIndex    *int              `json:"plan_index"`
	AuditEventID *string           `json:"audit_event_id"`
	StartedAt    project.Timestamp `json:"started_at"`
	DurationMS   int64             `json:"duration_ms"`
	Request      *HTTPRequest      `json:"request"`
	Response     *HTTPResponse     `json:"response"`
	Error        *string           `json:"error"`
}

// HTTPRequest represents a masked HTTP request recorded in evidence.
type HTTPRequest struct {
	Method  string   `json:"method"`
	URL     string   `json:"url"`
	Headers []Header `json:"headers"`
	Body    *Body    `json:"body"`
}

// HTTPResponse represents a masked HTTP response recorded in evidence.
type HTTPResponse struct {
	Status  int      `json:"status"`
	Headers []Header `json:"headers"`
	Body    *Body    `json:"body"`
}

// Header is a single ordered HTTP header name/value pair.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Body holds an encoded, masked, and length-bounded HTTP payload.
type Body struct {
	Encoding      string  `json:"encoding"`
	Content       string  `json:"content"`
	Truncated     bool    `json:"truncated"`
	OmittedReason *string `json:"omitted_reason"`
}

// ReproductionStep is one ordered step to reproduce a finding via curl.
type ReproductionStep struct {
	Step        int            `json:"step"`
	Description string         `json:"description"`
	AuthContext string         `json:"auth_context"`
	Curl        string         `json:"curl"`
	Note        *string        `json:"note"`
	Observed    ObservedResult `json:"observed"`
}

// ObservedResult summarizes the recorded outcome of one reproduction step.
type ObservedResult struct {
	Status     *int    `json:"status"`
	DurationMS int64   `json:"duration_ms"`
	Error      *string `json:"error"`
}

// Remediation holds deterministic class guidance and optional LLM prose.
type Remediation struct {
	Template RemediationTemplate `json:"template"`
	LLM      LLMRemediation      `json:"llm"`
}

// RemediationTemplate is the deterministic class-specific remediation guidance.
type RemediationTemplate struct {
	Title      string      `json:"title"`
	Summary    string      `json:"summary"`
	Actions    []string    `json:"actions"`
	References []Reference `json:"references"`
}

// Reference identifies a security standard or guidance entry (for example CWE).
type Reference struct {
	ID  string `json:"id"`
	URL string `json:"url"`
}

// LLMRemediation holds the status and optional LLM-generated supplemental text.
type LLMRemediation struct {
	Status     string  `json:"status"`
	Text       *string `json:"text"`
	Disclaimer *string `json:"disclaimer"`
}

// Coverage summarizes diagnostic reach, investigation warnings, and unverified candidates.
type Coverage struct {
	EndpointsTotal       int                      `json:"endpoints_total"`
	EndpointsWithHandler int                      `json:"endpoints_with_handler"`
	WarningCounts        []WarningCount           `json:"warning_counts"`
	Warnings             []CoverageWarning        `json:"warnings"`
	WarningsTruncated    bool                     `json:"warnings_truncated"`
	Candidates           []CandidateClassCoverage `json:"candidates"`
	UnverifiedCandidates []UnverifiedCandidate    `json:"unverified_candidates"`
}

// WarningCount holds the total count of one investigation warning code.
type WarningCount struct {
	Code  string `json:"code"`
	Count int    `json:"count"`
}

// CoverageWarning is one investigation warning surfaced in the coverage section.
type CoverageWarning struct {
	Code       string  `json:"code"`
	Message    string  `json:"message"`
	File       *string `json:"file"`
	Line       *int    `json:"line"`
	EndpointID *string `json:"endpoint_id"`
}

// CandidateClassCoverage aggregates candidate and verdict counts for one class.
type CandidateClassCoverage struct {
	Class         string `json:"class"`
	Total         int    `json:"total"`
	Verified      int    `json:"verified"`
	Vulnerable    int    `json:"vulnerable"`
	Inconclusive  int    `json:"inconclusive"`
	NotVulnerable int    `json:"not_vulnerable"`
}

// UnverifiedCandidate explains why a proposed candidate was not verified.
type UnverifiedCandidate struct {
	CandidateID string          `json:"candidate_id"`
	Class       string          `json:"class"`
	EndpointID  string          `json:"endpoint_id"`
	Source      *SourceLocation `json:"source"`
	Reason      string          `json:"reason"`
	ReasonCode  *string         `json:"reason_code"`
	Detail      string          `json:"detail"`
}

// Placeholder describes an authentication placeholder used in reproduction examples.
type Placeholder struct {
	Placeholder string   `json:"placeholder"`
	AuthContext string   `json:"auth_context"`
	Kind        string   `json:"kind"`
	Headers     []string `json:"headers"`
}

// FindingInput is the raw finding data supplied by FindingsSource.
type FindingInput struct {
	CandidateID       string
	Class             string
	EndpointID        string
	Source            *SourceLocation
	TentativeSeverity string
	Verdict           string
	ReasonCode        string
	ReasonMessage     string
	Reasoning         string
	LLMNote           *VerificationNoteInput
	EvidenceAvailable bool
	EvidenceError     string
	Exchanges         []ExchangeInput
}

// VerificationNoteInput carries an advisory LLM note recorded during verification.
type VerificationNoteInput struct {
	Origin string
	Text   string
	Model  string
}

// ExchangeInput is one recorded HTTP exchange supplied by FindingsSource.
type ExchangeInput struct {
	Seq          int
	PlanIndex    *int
	AuthContext  string
	AuditEventID *string
	StartedAt    project.Timestamp
	DurationMS   int64
	Request      *RawHTTPRequest
	Response     *RawHTTPResponse
	ErrorKind    *string
	DetailError  string
}

// RawHTTPRequest is a recorded request before report-time re-masking and formatting.
type RawHTTPRequest struct {
	Method        string
	URL           string
	Headers       http.Header
	Body          []byte
	BodyTruncated bool
}

// RawHTTPResponse is a recorded response before report-time decompression, re-masking, and formatting.
type RawHTTPResponse struct {
	Status        int
	Headers       http.Header
	Body          []byte
	BodyTruncated bool
}

// CandidateStatusInput carries approval and planning metadata for one candidate.
type CandidateStatusInput struct {
	CandidateID         string
	Approved            bool
	Approvable          bool
	UnapprovableCode    string
	UnapprovableMessage string
	PlanNotes           []string
}

// InvestigationInput carries normalized endpoints, candidates, and warnings from investigation.
type InvestigationInput struct {
	Endpoints  []EndpointInput
	Candidates []CandidateInput
	Warnings   []WarningInput
}

// EndpointInput represents one normalized OpenAPI endpoint and its optional handler location.
type EndpointInput struct {
	ID      string
	Method  string
	Path    string
	Handler *SourceLocation
}

// CandidateInput represents one persisted investigation candidate.
type CandidateInput struct {
	ID                string
	Class             string
	EndpointID        string
	Source            *SourceLocation
	Rationale         string
	TentativeSeverity string
}

// WarningInput represents one persisted investigation or static-analysis warning.
type WarningInput struct {
	Code       string
	Message    string
	File       string
	Line       int
	EndpointID string
}

// AuthContextInfoInput carries non-secret authentication context metadata.
type AuthContextInfoInput struct {
	Name    string
	Kind    string
	Headers []string
}
