package verify

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/transport"
	"github.com/sudabon/whiteknight/internal/verify/oracle"
)

const rejectAuditTimeout = 10 * time.Second

// ScopeDecisionRecorder records denied scope decisions when the plan guard
// rejects an unplanned request. *audit.Recorder satisfies this via an adapter.
type ScopeDecisionRecorder interface {
	RecordScopeDecision(ctx context.Context, q audit.DBTX, in audit.ScopeDecisionInput) (uuid.UUID, error)
}

// ResponseMeta holds Scope Gate metadata extracted from an HTTP response.
type ResponseMeta struct {
	ExchangeID    uuid.UUID
	HasExchangeID bool
	Timing        time.Duration
	HasTiming     bool
	Truncated     bool
}

// ResponseMetaExtractor reads Scope Gate metadata from resp.
type ResponseMetaExtractor func(resp *http.Response) ResponseMeta

// DefaultResponseMeta extracts ExchangeID, Timing, and BodyTruncated from a
// Scope Gate response. Responses not produced by Scope Gate yield zero meta.
func DefaultResponseMeta(resp *http.Response) ResponseMeta {
	id, ok := transport.ExchangeID(resp)
	if !ok {
		return ResponseMeta{}
	}
	return ResponseMeta{
		ExchangeID:    id,
		HasExchangeID: true,
		Timing:        transport.Timing(resp),
		HasTiming:     true,
		Truncated:     transport.BodyTruncated(resp),
	}
}

// ObservedExchange holds the transport-level metadata captured by Observer for
// a single matched plan entry.
type ObservedExchange struct {
	AuditExchangeID *uuid.UUID
	HasTiming       bool
	NetworkDuration time.Duration
	BodyTruncated   bool
	Err             error
	ErrorKind       string
}

// AuditAbort tracks an unrecoverable audit persistence failure for a run and
// cancels the run context immediately so no further active requests can leave.
type AuditAbort struct {
	aborted atomic.Bool
	cancel  context.CancelFunc
}

// NewAuditAbort returns an AuditAbort bound to cancel.
func NewAuditAbort(cancel context.CancelFunc) *AuditAbort {
	return &AuditAbort{cancel: cancel}
}

// Trigger marks the run aborted due to an audit failure and cancels the context.
func (a *AuditAbort) Trigger() {
	if a == nil {
		return
	}
	a.aborted.Store(true)
	if a.cancel != nil {
		a.cancel()
	}
}

// Aborted reports whether Trigger has been called.
func (a *AuditAbort) Aborted() bool {
	return a != nil && a.aborted.Load()
}

// Observer sits between the plan guard and the credential harness (Design D4 [3]).
// It disables retries on every request, never enables redirect following, captures
// Scope Gate metadata keyed by checks.PlanIndexOf(req), reports Timing into any
// oracle.Measure slot on the request context, and aborts the run if audit
// recording fails.
type Observer struct {
	next        checks.Sender
	extractMeta ResponseMetaExtractor
	abort       *AuditAbort

	mu          sync.Mutex
	byPlanIndex map[int]ObservedExchange
}

// Ensure *Observer implements checks.Sender.
var _ checks.Sender = (*Observer)(nil)

// ObserverOption customizes an Observer.
type ObserverOption func(*Observer)

// WithResponseMetaExtractor overrides how Scope Gate metadata is read from responses (for tests).
func WithResponseMetaExtractor(fn ResponseMetaExtractor) ObserverOption {
	return func(o *Observer) {
		if fn != nil {
			o.extractMeta = fn
		}
	}
}

// NewObserver creates an Observer wrapping next.
func NewObserver(next checks.Sender, abort *AuditAbort, opts ...ObserverOption) *Observer {
	o := &Observer{
		next:        next,
		extractMeta: DefaultResponseMeta,
		abort:       abort,
		byPlanIndex: make(map[int]ObservedExchange),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(o)
		}
	}
	return o
}

// Do forwards req to next with transport.WithNoRetry(ctx), captures Scope Gate
// metadata keyed by PlanIndexOf(req), and triggers abort on audit failures.
func (o *Observer) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	if o.abort.Aborted() {
		return nil, context.Canceled
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sendCtx := transport.WithNoRetry(ctx)

	resp, err := o.next.Do(sendCtx, req)

	planIdx, hasPlanIdx := checks.PlanIndexOf(req)

	if err != nil {
		if errors.Is(err, audit.ErrRecordFailed) {
			o.abort.Trigger()
		}
		if hasPlanIdx {
			o.mu.Lock()
			o.byPlanIndex[planIdx] = ObservedExchange{
				Err:       err,
				ErrorKind: ClassifyExchangeError(err),
			}
			o.mu.Unlock()
		}
		return nil, err
	}

	meta := o.extractMeta(resp)
	if meta.HasTiming {
		oracle.ReportTiming(req, meta.Timing)
	}
	if hasPlanIdx {
		obs := ObservedExchange{
			HasTiming:       meta.HasTiming,
			NetworkDuration: meta.Timing,
			BodyTruncated:   meta.Truncated,
		}
		if meta.HasExchangeID {
			id := meta.ExchangeID
			obs.AuditExchangeID = &id
		}
		o.mu.Lock()
		o.byPlanIndex[planIdx] = obs
		o.mu.Unlock()
	}
	return resp, nil
}

// Lookup returns the ObservedExchange recorded for planIdx, if any.
func (o *Observer) Lookup(planIdx int) (ObservedExchange, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	obs, ok := o.byPlanIndex[planIdx]
	return obs, ok
}

// NewRejectAuditor returns a checks.OnRejectFunc that synchronously records
// denied scope_decision audit events (reason outside_approved_plan, hop 0)
// and triggers abort if recording fails. Context cancellation/timeout rejections
// are not recorded as unplanned sends.
func NewRejectAuditor(
	recorder ScopeDecisionRecorder,
	db audit.DBTX,
	projectID uuid.UUID,
	candidateID string,
	abort *AuditAbort,
) checks.OnRejectFunc {
	return func(ctx context.Context, req *http.Request, rejectErr error) {
		if errors.Is(rejectErr, context.Canceled) || errors.Is(rejectErr, context.DeadlineExceeded) {
			return
		}
		if !errors.Is(rejectErr, checks.ErrNotPlanned) {
			return
		}

		method := "UNKNOWN"
		host := ""
		rawURL := ""
		authCtx := ""
		if req != nil {
			if req.Method != "" {
				method = req.Method
			}
			if req.URL != nil {
				rawURL = req.URL.String()
				host = req.URL.Hostname()
			}
			if a, ok := checks.AuthContextOf(req); ok {
				authCtx = a
			}
		}

		baseCtx := ctx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		recCtx, cancel := context.WithTimeout(context.WithoutCancel(baseCtx), rejectAuditTimeout)
		defer cancel()

		_, err := recorder.RecordScopeDecision(recCtx, db, audit.ScopeDecisionInput{
			ProjectID:   projectID,
			Actor:       audit.System(),
			Allowed:     false,
			Reason:      audit.ReasonOutsideApprovedPlan,
			Method:      method,
			Host:        host,
			Hop:         0,
			Attempt:     1,
			URL:         rawURL,
			CandidateID: candidateID,
			AuthCtx:     authCtx,
		})
		if err != nil {
			abort.Trigger()
		}
	}
}

// ClassifyExchangeError maps an exchange error to one of the six evidence error
// kinds defined in Design D8. Returns "" when err is nil.
func ClassifyExchangeError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, checks.ErrNotPlanned) {
		return ErrorKindOutsideApprovedPlan
	}
	if errors.Is(err, transport.ErrOutOfScope) {
		return ErrorKindOutOfScope
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, transport.ErrTimeout) {
		return ErrorKindTimeout
	}
	if errors.Is(err, context.Canceled) {
		return ErrorKindCancelled
	}
	if errors.Is(err, transport.ErrResolution) {
		return ErrorKindConnectionError
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.Timeout() {
			return ErrorKindTimeout
		}
		return ErrorKindConnectionError
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return ErrorKindTimeout
		}
		return ErrorKindConnectionError
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return ErrorKindConnectionError
	}
	var addrErr *net.AddrError
	if errors.As(err, &addrErr) {
		return ErrorKindConnectionError
	}
	if errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrorKindConnectionError
	}
	return ErrorKindSendError
}

// BuildExchangeRecords merges checks.RunVerify's recorded exchanges with the
// Observer's per-plan-entry Scope Gate observations.
func BuildExchangeRecords(exchanges []checks.HTTPExchange, obs *Observer) []ExchangeRecord {
	out := make([]ExchangeRecord, 0, len(exchanges))
	for _, ex := range exchanges {
		rec := ExchangeRecord{
			Seq:            ex.Sequence,
			PlanIndex:      ex.PlanIndex,
			AuthCtx:        ex.AuthCtx,
			Method:         ex.Method,
			URL:            ex.URL,
			RequestHeaders: ex.RequestHeaders,
			RequestBody:    ex.RequestBody,
			StartedAt:      ex.StartedAt,
			DurationMS:     ex.Duration.Milliseconds(),
		}

		var (
			observed ObservedExchange
			hasObs   bool
		)
		if obs != nil && ex.PlanIndex != nil {
			observed, hasObs = obs.Lookup(*ex.PlanIndex)
		}
		if hasObs {
			rec.AuditExchangeID = observed.AuditExchangeID
			if observed.HasTiming {
				ms := observed.NetworkDuration.Milliseconds()
				rec.NetworkDurationMS = &ms
			}
		}

		if ex.Err == nil && ex.Error == "" {
			rec.HasResponse = true
			rec.Status = ex.StatusCode
			rec.ResponseHeaders = ex.ResponseHeaders
			rec.ResponseBody = ex.ResponseBody
			rec.ResponseTruncated = ex.ResponseTruncated || (hasObs && observed.BodyTruncated)
		} else {
			kind := ClassifyExchangeError(ex.Err)
			if kind == "" {
				kind = ErrorKindSendError
			}
			rec.ErrorKind = &kind
		}

		out = append(out, rec)
	}
	return out
}

// RunCandidateWithChain executes chk.Verify through the fixed D4 transport chain:
// [1] exchangeRecorder -> [2] planGuard -> [3] Observer -> [4] harness -> [5] Scope Gate.
func RunCandidateWithChain(
	ctx context.Context,
	chk checks.Check,
	cand checks.Candidate,
	env *checks.TargetEnv,
	plan []checks.PlannedRequest,
	harness checks.Sender,
	recorder ScopeDecisionRecorder,
	auditDB audit.DBTX,
	projectID uuid.UUID,
	abort *AuditAbort,
	opts ...checks.VerifyOption,
) (checks.VerifyResult, *Observer, error) {
	obs := NewObserver(harness, abort)
	onReject := NewRejectAuditor(recorder, auditDB, projectID, cand.ID, abort)

	verifyOpts := make([]checks.VerifyOption, 0, len(opts)+1)
	verifyOpts = append(verifyOpts, opts...)
	verifyOpts = append(verifyOpts, checks.WithOnReject(onReject))

	res, err := checks.RunVerify(ctx, chk, cand, env, plan, obs, verifyOpts...)
	return res, obs, err
}
