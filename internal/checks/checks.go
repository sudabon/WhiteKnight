// Package checks defines the contract and shared data for Check plugins.
package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/sudabon/whiteknight/internal/model"
)

// Check describes a plugin with static, planning, and verification phases.
type Check interface {
	Class() model.VulnClass
	Destructive() bool
	Propose(ctx context.Context, m *model.CanonicalModel) ([]Candidate, error)
	Plan(ctx context.Context, c Candidate, env *TargetEnv) ([]PlannedRequest, error)
	Verify(ctx context.Context, c Candidate, env *TargetEnv, send Sender) (Verdict, Evidence, error)
}

// Sender is the transport interface available to a Check during verification.
type Sender interface {
	Do(ctx context.Context, req *http.Request) (*http.Response, error)
}

type Candidate struct {
	ID            string                `json:"id"`
	Class         model.VulnClass       `json:"class"`
	Endpoint      model.EndpointRef     `json:"endpoint"`
	SourceRef     *model.SourceLocation `json:"source_ref"`
	Rationale     string                `json:"rationale"`
	Tentative     model.Severity        `json:"tentative"`
	Discriminator string                `json:"discriminator,omitempty"`
	RuleIDs       []string              `json:"rule_ids,omitempty"`
}

type PlannedRequest struct {
	AuthCtx string            `json:"auth_ctx"`
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    []byte            `json:"body"`
	Note    string            `json:"note"`
}

// Verdict is the outcome of a Check. Its zero value is inconclusive.
type Verdict int

const (
	VerdictInconclusive Verdict = iota
	VerdictNotVulnerable
	VerdictVulnerable
)

var verdictNames = [...]string{"inconclusive", "not_vulnerable", "vulnerable"}

func (v Verdict) String() string {
	if v < 0 || int(v) >= len(verdictNames) {
		return fmt.Sprintf("Verdict(%d)", v)
	}
	return verdictNames[v]
}

func (v Verdict) MarshalJSON() ([]byte, error) {
	if v < 0 || int(v) >= len(verdictNames) {
		return nil, fmt.Errorf("invalid verdict %d", v)
	}
	return json.Marshal(verdictNames[v])
}

func (v *Verdict) UnmarshalJSON(data []byte) error {
	var name string
	if err := json.Unmarshal(data, &name); err != nil {
		return err
	}
	index := slices.Index(verdictNames[:], name)
	if index == -1 {
		return fmt.Errorf("invalid verdict %q", name)
	}
	*v = Verdict(index)
	return nil
}

type Evidence struct {
	Exchanges []HTTPExchange `json:"exchanges"`
	Reasoning string         `json:"reasoning"`
}

// HTTPExchange holds the data associated with one exchange attempt.
type HTTPExchange struct {
	Sequence          int           `json:"sequence"`
	AuthCtx           string        `json:"auth_ctx"`
	PlanIndex         *int          `json:"plan_index,omitempty"`
	Method            string        `json:"method"`
	URL               string        `json:"url"`
	RequestHeaders    http.Header   `json:"request_headers"`
	RequestBody       []byte        `json:"request_body"`
	StatusCode        int           `json:"status_code,omitempty"`
	ResponseHeaders   http.Header   `json:"response_headers,omitempty"`
	ResponseBody      []byte        `json:"response_body,omitempty"`
	ResponseTruncated bool          `json:"response_truncated,omitempty"`
	Error             string        `json:"error,omitempty"`
	Err               error         `json:"-"`
	StartedAt         time.Time     `json:"started_at"`
	Duration          time.Duration `json:"duration"`
}

type VerifyResult struct {
	Verdict    Verdict  `json:"verdict"`
	Evidence   Evidence `json:"evidence"`
	Violations []string `json:"violations,omitempty"`
}

// NotPlannableError indicates that the input cannot produce a plan.
type NotPlannableError struct{ Reason string }

func (e *NotPlannableError) Error() string { return e.Reason }

// ErrNotPlanned indicates that a request has no matching unused plan entry.
var ErrNotPlanned = errors.New("request is not in the approved plan")

type Limits struct {
	MaxPlanRequests      int
	MaxPlanBodyBytes     int
	MaxResponseBodyBytes int
}

// DefaultLimits returns the standard request count and body size limits.
func DefaultLimits() Limits {
	return Limits{MaxPlanRequests: 200, MaxPlanBodyBytes: 64 * 1024, MaxResponseBodyBytes: 1024 * 1024}
}

// TargetEnv describes the API and the available authentication contexts.
type TargetEnv struct {
	BaseURL      *url.URL
	Model        *model.CanonicalModel
	AuthContexts []AuthContextInfo
}

// AuthContextInfo describes an authentication context without its credentials.
type AuthContextInfo struct {
	Name              string
	CredentialHeaders []string
	KnownObjectIDs    map[string][]string
}

const anonymous = "anonymous"

// LookupAuthContext returns the named context, including the implicit anonymous context.
func (env *TargetEnv) LookupAuthContext(name string) (AuthContextInfo, bool) {
	if name == anonymous {
		return AuthContextInfo{Name: anonymous}, true
	}
	if env != nil && name != "" {
		for _, info := range env.AuthContexts {
			if info.Name == name {
				return info, true
			}
		}
	}
	return AuthContextInfo{}, false
}
