package verify_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/transport"
	"github.com/sudabon/whiteknight/internal/verify"
	"github.com/sudabon/whiteknight/internal/verify/oracle"
)

type senderFunc func(ctx context.Context, req *http.Request) (*http.Response, error)

func (f senderFunc) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	return f(ctx, req)
}

type fakeCheck struct {
	class       model.VulnClass
	destructive bool
	verifyFn    func(ctx context.Context, c checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error)
}

func (f *fakeCheck) Class() model.VulnClass { return f.class }
func (f *fakeCheck) Destructive() bool      { return f.destructive }
func (f *fakeCheck) Propose(context.Context, *model.CanonicalModel) ([]checks.Candidate, error) {
	return nil, nil
}
func (f *fakeCheck) Plan(context.Context, checks.Candidate, *checks.TargetEnv) ([]checks.PlannedRequest, error) {
	return nil, nil
}
func (f *fakeCheck) Verify(ctx context.Context, c checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
	return f.verifyFn(ctx, c, env, send)
}

func TestObserver(t *testing.T) {
	t.Run("collects_meta_reports_timing_and_passes_no_retry", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		abort := verify.NewAuditAbort(cancel)

		wantExID := uuid.New()
		wantTiming := 123 * time.Millisecond

		downstream := senderFunc(func(_ context.Context, _ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("ok")),
			}, nil
		})
		obs := verify.NewObserver(downstream, abort, verify.WithResponseMetaExtractor(func(*http.Response) verify.ResponseMeta {
			return verify.ResponseMeta{
				ExchangeID:    wantExID,
				HasExchangeID: true,
				Timing:        wantTiming,
				HasTiming:     true,
				Truncated:     true,
			}
		}))

		plan := []checks.PlannedRequest{{
			AuthCtx: "anonymous",
			Method:  http.MethodGet,
			URL:     "https://api.example.com/items",
		}}
		var measured oracle.Measurement
		chk := &fakeCheck{
			class: model.VulnClass("x_obs"),
			verifyFn: func(vCtx context.Context, _ checks.Candidate, _ *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
				req, err := checks.NewRequest(vCtx, plan[0])
				if err != nil {
					return checks.VerdictInconclusive, checks.Evidence{}, err
				}
				resp, m, err := oracle.Measure(vCtx, send, req)
				if err != nil {
					return checks.VerdictInconclusive, checks.Evidence{}, err
				}
				_ = resp.Body.Close()
				measured = m
				return checks.VerdictNotVulnerable, checks.Evidence{Reasoning: "ok"}, nil
			},
		}
		cand := checks.Candidate{
			ID:        "c-1",
			Class:     chk.Class(),
			Endpoint:  model.EndpointRef{ID: "GET /items"},
			SourceRef: &model.SourceLocation{File: "app.go", Line: 1},
		}

		res, err := checks.RunVerify(ctx, chk, cand, &checks.TargetEnv{}, plan, obs)
		if err != nil {
			t.Fatalf("RunVerify: %v", err)
		}
		if !measured.OK || measured.Duration != wantTiming {
			t.Fatalf("measured = %+v, want OK=true Duration=%s", measured, wantTiming)
		}
		got, ok := obs.Lookup(0)
		if !ok {
			t.Fatal("expected observation for plan index 0")
		}
		if got.AuditExchangeID == nil || *got.AuditExchangeID != wantExID {
			t.Fatalf("AuditExchangeID = %v, want %s", got.AuditExchangeID, wantExID)
		}
		if !got.BodyTruncated {
			t.Fatal("expected BodyTruncated=true")
		}
		recs := verify.BuildExchangeRecords(res.Evidence.Exchanges, obs)
		if len(recs) != 1 || !recs[0].ResponseTruncated || recs[0].NetworkDurationMS == nil || *recs[0].NetworkDurationMS != 123 {
			t.Fatalf("unexpected exchange records: %+v", recs)
		}
		if abort.Aborted() {
			t.Fatal("abort should not be triggered on success")
		}
	})

	t.Run("audit_failure_triggers_abort_and_cancels_context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		abort := verify.NewAuditAbort(cancel)

		downstream := senderFunc(func(_ context.Context, _ *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("store down: %w", audit.ErrRecordFailed)
		})
		obs := verify.NewObserver(downstream, abort)

		req, err := checks.NewRequest(ctx, checks.PlannedRequest{
			AuthCtx: "anonymous",
			Method:  http.MethodGet,
			URL:     "https://api.example.com/items",
		})
		if err != nil {
			t.Fatal(err)
		}
		resp, doErr := obs.Do(ctx, req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(doErr, audit.ErrRecordFailed) {
			t.Fatalf("Do error = %v, want ErrRecordFailed", doErr)
		}
		if !abort.Aborted() {
			t.Fatal("expected abort flag to be set")
		}
		if ctx.Err() == nil {
			t.Fatal("expected run context to be cancelled")
		}
	})
}

type fakeScopeRecorder struct {
	mu     sync.Mutex
	inputs []audit.ScopeDecisionInput
	err    error
}

func (f *fakeScopeRecorder) RecordScopeDecision(_ context.Context, _ audit.DBTX, in audit.ScopeDecisionInput) (uuid.UUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inputs = append(f.inputs, in)
	if f.err != nil {
		return uuid.Nil, f.err
	}
	return uuid.New(), nil
}

func TestRejectAudit(t *testing.T) {
	projectID := uuid.New()

	t.Run("records_one_decision_per_unplanned_rejection", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		abort := verify.NewAuditAbort(cancel)
		rec := &fakeScopeRecorder{}
		onReject := verify.NewRejectAuditor(rec, nil, projectID, "c-42", abort)

		req, err := checks.NewRequest(ctx, checks.PlannedRequest{
			AuthCtx: "userA",
			Method:  http.MethodGet,
			URL:     "https://api.example.com/orders/999",
		})
		if err != nil {
			t.Fatal(err)
		}
		onReject(ctx, req, fmt.Errorf("%w: no matching entry", checks.ErrNotPlanned))

		if len(rec.inputs) != 1 {
			t.Fatalf("recorded %d decisions, want 1", len(rec.inputs))
		}
		in := rec.inputs[0]
		if in.Allowed || in.Reason != audit.ReasonOutsideApprovedPlan || in.CandidateID != "c-42" || in.AuthCtx != "userA" || in.Hop != 0 || in.Host != "api.example.com" || in.Method != http.MethodGet {
			t.Fatalf("unexpected ScopeDecisionInput: %+v", in)
		}
		if abort.Aborted() {
			t.Fatal("abort should not be triggered")
		}
	})

	t.Run("cancellation_rejection_not_recorded", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		abort := verify.NewAuditAbort(cancel)
		rec := &fakeScopeRecorder{}
		onReject := verify.NewRejectAuditor(rec, nil, projectID, "c-42", abort)

		req, _ := checks.NewRequest(context.Background(), checks.PlannedRequest{
			AuthCtx: "userA",
			Method:  http.MethodGet,
			URL:     "https://api.example.com/orders/999",
		})
		onReject(ctx, req, context.Canceled)
		onReject(ctx, req, context.DeadlineExceeded)
		if len(rec.inputs) != 0 {
			t.Fatalf("expected 0 audit decisions for cancelled/timed-out sends, got %d", len(rec.inputs))
		}
	})

	t.Run("audit_failure_sets_abort", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		abort := verify.NewAuditAbort(cancel)
		rec := &fakeScopeRecorder{err: fmt.Errorf("db down: %w", audit.ErrRecordFailed)}
		onReject := verify.NewRejectAuditor(rec, nil, projectID, "c-42", abort)

		req, _ := checks.NewRequest(ctx, checks.PlannedRequest{
			AuthCtx: "userA",
			Method:  http.MethodGet,
			URL:     "https://api.example.com/orders/999",
		})
		onReject(ctx, req, checks.ErrNotPlanned)
		if !abort.Aborted() {
			t.Fatal("expected abort flag to be set when RecordScopeDecision fails")
		}
		if ctx.Err() == nil {
			t.Fatal("expected context to be cancelled")
		}
	})
}

func TestClassifyExchangeError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{name: "outside_approved_plan", err: fmt.Errorf("wrap: %w", checks.ErrNotPlanned), want: verify.ErrorKindOutsideApprovedPlan},
		{name: "out_of_scope", err: &transport.ScopeError{Reason: transport.ReasonInternalAddressBlocked, Host: "10.0.0.1"}, want: verify.ErrorKindOutOfScope},
		{name: "timeout_deadline", err: fmt.Errorf("wrap: %w", context.DeadlineExceeded), want: verify.ErrorKindTimeout},
		{name: "timeout_transport", err: fmt.Errorf("wrap: %w", transport.ErrTimeout), want: verify.ErrorKindTimeout},
		{name: "cancelled", err: fmt.Errorf("wrap: %w", context.Canceled), want: verify.ErrorKindCancelled},
		{name: "connection_resolution", err: fmt.Errorf("wrap: %w", transport.ErrResolution), want: verify.ErrorKindConnectionError},
		{name: "connection_op_error", err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}, want: verify.ErrorKindConnectionError},
		{name: "send_error_harness", err: authctx.ErrUnknownAuthContext, want: verify.ErrorKindSendError},
		{name: "send_error_other", err: errors.New("unexpected error"), want: verify.ErrorKindSendError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := verify.ClassifyExchangeError(tc.err); got != tc.want {
				t.Fatalf("ClassifyExchangeError(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

type staticResolver struct {
	addrs map[string][]netip.Addr
}

func (r staticResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := r.addrs[host]; ok {
		return a, nil
	}
	return nil, errors.New("host not found")
}

func TestChain(t *testing.T) {
	t.Run("CredentialsNotInEvidence", func(t *testing.T) {
		ctx := context.Background()
		pool := newPool(t)
		env := newTestEnvelope(t)
		projectSvc := project.NewService(pool)
		auditStore := audit.NewStore(env)
		authSvc := authctx.NewService(pool, env, projectSvc, nil)
		masker := mask.New(authSvc)
		recorder := audit.NewRecorder(auditStore, masker)
		authSvc.SetAuditor(recorder)
		gate := transport.NewGate(projectSvc.Repository(), recorder, pool)

		var gotAuthHeader atomic.Value
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuthHeader.Store(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()

		projectID := seedProject(t, pool, projectSvc, project.Metadata{
			Name:                  "chain-creds",
			StartURL:              srv.URL + "/",
			AllowedAPIDomains:     []string{"127.0.0.1"},
			AllowedInternalCIDRs:  []string{"127.0.0.1/32"},
			RateLimitRPS:          50,
			MaxConcurrency:        4,
			RequestTimeoutSeconds: 10,
		})
		if _, err := authSvc.Register(ctx, projectID, "op-1", authctx.RegisterInput{
			Name:   "userA",
			Kind:   authctx.KindBearer,
			Secret: authctx.NewSecretString("tok-A-0001"),
		}); err != nil {
			t.Fatalf("Register userA: %v", err)
		}
		transitionProjectToVerifying(t, projectSvc, projectID)

		gateSender, err := gate.ForProject(ctx, projectID)
		if err != nil {
			t.Fatalf("gate.ForProject: %v", err)
		}
		harness, err := authSvc.NewHarness(ctx, projectID, gateSender)
		if err != nil {
			t.Fatalf("authSvc.NewHarness: %v", err)
		}

		plan := []checks.PlannedRequest{{
			AuthCtx: "userA",
			Method:  http.MethodGet,
			URL:     srv.URL + "/orders/1",
		}}
		chk := &fakeCheck{
			class: model.VulnClass("bola"),
			verifyFn: func(vCtx context.Context, _ checks.Candidate, _ *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
				req, reqErr := checks.NewRequest(vCtx, plan[0])
				if reqErr != nil {
					return checks.VerdictInconclusive, checks.Evidence{}, reqErr
				}
				resp, doErr := send.Do(vCtx, req)
				if doErr != nil {
					return checks.VerdictInconclusive, checks.Evidence{}, doErr
				}
				_ = resp.Body.Close()
				return checks.VerdictNotVulnerable, checks.Evidence{Reasoning: "checked"}, nil
			},
		}
		cand := checks.Candidate{
			ID:        "c-1",
			Class:     model.VulnClass("bola"),
			Endpoint:  model.EndpointRef{ID: "GET /orders/{id}"},
			SourceRef: &model.SourceLocation{File: "app.go", Line: 1},
		}
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		abort := verify.NewAuditAbort(cancel)

		res, obs, err := verify.RunCandidateWithChain(runCtx, chk, cand, &checks.TargetEnv{}, plan, harness, recorder, pool, projectID, abort)
		if err != nil {
			t.Fatalf("RunCandidateWithChain: %v", err)
		}

		// 1. Target received real Bearer tok-A-0001.
		if hdr, _ := gotAuthHeader.Load().(string); hdr != "Bearer tok-A-0001" {
			t.Fatalf("target Authorization header = %q, want %q", hdr, "Bearer tok-A-0001")
		}

		// 2. Evidence request has NO Authorization header and has AuthCtx="userA".
		recs := verify.BuildExchangeRecords(res.Evidence.Exchanges, obs)
		if len(recs) != 1 {
			t.Fatalf("len(recs) = %d, want 1", len(recs))
		}
		if recs[0].AuthCtx != "userA" {
			t.Fatalf("AuthCtx = %q, want userA", recs[0].AuthCtx)
		}
		if recs[0].RequestHeaders.Get("Authorization") != "" {
			t.Fatalf("evidence request must not include Authorization header, got %q", recs[0].RequestHeaders.Get("Authorization"))
		}
		if recs[0].AuditExchangeID == nil {
			t.Fatal("expected AuditExchangeID to be populated")
		}

		// 3. Audit http_exchange has Authorization masked to ****.
		events, err := auditStore.List(ctx, pool, audit.ListFilter{
			ProjectID: projectID,
			Types:     []audit.EventType{audit.TypeHTTPExchange},
		})
		if err != nil || len(events) != 1 {
			t.Fatalf("audit http_exchange list = (%d, %v), want 1", len(events), err)
		}
		if events[0].ID != *recs[0].AuditExchangeID {
			t.Fatalf("audit ID %s != evidence AuditExchangeID %s", events[0].ID, *recs[0].AuditExchangeID)
		}
		var detail struct {
			Request struct {
				Headers map[string][]string `json:"headers"`
			} `json:"request"`
		}
		if err := json.Unmarshal(events[0].Detail, &detail); err != nil {
			t.Fatalf("unmarshal audit detail: %v", err)
		}
		authVals := detail.Request.Headers["Authorization"]
		if len(authVals) != 1 || authVals[0] != "****" {
			t.Fatalf("audit Authorization header = %v, want [****]", authVals)
		}
	})

	t.Run("OutsidePlanNotDelivered", func(t *testing.T) {
		ctx := context.Background()
		pool := newPool(t)
		env := newTestEnvelope(t)
		projectSvc := project.NewService(pool)
		auditStore := audit.NewStore(env)
		authSvc := authctx.NewService(pool, env, projectSvc, nil)
		masker := mask.New(authSvc)
		recorder := audit.NewRecorder(auditStore, masker)
		authSvc.SetAuditor(recorder)
		gate := transport.NewGate(projectSvc.Repository(), recorder, pool)

		var targetHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			targetHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		projectID := seedProject(t, pool, projectSvc, project.Metadata{
			Name:                  "chain-outside-plan",
			StartURL:              srv.URL + "/",
			AllowedAPIDomains:     []string{"127.0.0.1"},
			AllowedInternalCIDRs:  []string{"127.0.0.1/32"},
			RateLimitRPS:          50,
			MaxConcurrency:        4,
			RequestTimeoutSeconds: 10,
		})
		transitionProjectToVerifying(t, projectSvc, projectID)

		gateSender, _ := gate.ForProject(ctx, projectID)
		harness, _ := authSvc.NewHarness(ctx, projectID, gateSender)

		plan := []checks.PlannedRequest{{
			AuthCtx: "anonymous",
			Method:  http.MethodGet,
			URL:     srv.URL + "/orders/1",
		}}
		chk := &fakeCheck{
			class: model.VulnClass("bola"),
			verifyFn: func(vCtx context.Context, _ checks.Candidate, _ *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
				req, _ := checks.NewRequest(vCtx, checks.PlannedRequest{
					AuthCtx: "anonymous",
					Method:  http.MethodGet,
					URL:     srv.URL + "/orders/999",
				})
				if resp, sendErr := send.Do(vCtx, req); sendErr == nil && resp != nil {
					_ = resp.Body.Close()
				}
				return checks.VerdictVulnerable, checks.Evidence{Reasoning: "attempted unplanned"}, nil
			},
		}
		cand := checks.Candidate{
			ID:        "c-unplanned",
			Class:     model.VulnClass("bola"),
			Endpoint:  model.EndpointRef{ID: "GET /orders/{id}"},
			SourceRef: &model.SourceLocation{File: "app.go", Line: 1},
		}
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		abort := verify.NewAuditAbort(cancel)

		res, obs, err := verify.RunCandidateWithChain(runCtx, chk, cand, &checks.TargetEnv{}, plan, harness, recorder, pool, projectID, abort)
		if err != nil {
			t.Fatalf("RunCandidateWithChain: %v", err)
		}
		if targetHits.Load() != 0 {
			t.Fatalf("target received %d requests, want 0", targetHits.Load())
		}
		if res.Verdict != checks.VerdictInconclusive || len(res.Violations) == 0 {
			t.Fatalf("expected inconclusive with violations, got verdict=%s violations=%v", res.Verdict, res.Violations)
		}
		recs := verify.BuildExchangeRecords(res.Evidence.Exchanges, obs)
		if len(recs) != 1 || recs[0].PlanIndex != nil || recs[0].AuditExchangeID != nil || recs[0].ErrorKind == nil || *recs[0].ErrorKind != verify.ErrorKindOutsideApprovedPlan {
			t.Fatalf("unexpected evidence exchange: %+v", recs)
		}

		decisions, err := auditStore.List(ctx, pool, audit.ListFilter{
			ProjectID: projectID,
			Types:     []audit.EventType{audit.TypeScopeDecision},
		})
		if err != nil || len(decisions) != 1 {
			t.Fatalf("scope_decisions = (%d, %v), want 1", len(decisions), err)
		}
		var sum map[string]any
		_ = json.Unmarshal(decisions[0].Summary, &sum)
		if sum["decision"] != "denied" || sum["reason"] != audit.ReasonOutsideApprovedPlan || sum["candidate_id"] != "c-unplanned" {
			t.Fatalf("unexpected scope_decision summary: %+v", sum)
		}
	})

	t.Run("NoRetryOn503", func(t *testing.T) {
		ctx := context.Background()
		pool := newPool(t)
		env := newTestEnvelope(t)
		projectSvc := project.NewService(pool)
		auditStore := audit.NewStore(env)
		authSvc := authctx.NewService(pool, env, projectSvc, nil)
		masker := mask.New(authSvc)
		recorder := audit.NewRecorder(auditStore, masker)
		authSvc.SetAuditor(recorder)
		gate := transport.NewGate(projectSvc.Repository(), recorder, pool)

		var targetHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			targetHits.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		projectID := seedProject(t, pool, projectSvc, project.Metadata{
			Name:                  "chain-no-retry",
			StartURL:              srv.URL + "/",
			AllowedAPIDomains:     []string{"127.0.0.1"},
			AllowedInternalCIDRs:  []string{"127.0.0.1/32"},
			RateLimitRPS:          50,
			MaxConcurrency:        4,
			RequestTimeoutSeconds: 10,
		})
		transitionProjectToVerifying(t, projectSvc, projectID)

		gateSender, _ := gate.ForProject(ctx, projectID)
		harness, _ := authSvc.NewHarness(ctx, projectID, gateSender)

		plan := []checks.PlannedRequest{{
			AuthCtx: "anonymous",
			Method:  http.MethodGet,
			URL:     srv.URL + "/health",
		}}
		chk := &fakeCheck{
			class: model.VulnClass("bola"),
			verifyFn: func(vCtx context.Context, _ checks.Candidate, _ *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
				req, _ := checks.NewRequest(vCtx, plan[0])
				resp, doErr := send.Do(vCtx, req)
				if doErr != nil {
					return checks.VerdictInconclusive, checks.Evidence{}, doErr
				}
				_ = resp.Body.Close()
				return checks.VerdictInconclusive, checks.Evidence{Reasoning: "503"}, nil
			},
		}
		cand := checks.Candidate{
			ID:        "c-503",
			Class:     model.VulnClass("bola"),
			Endpoint:  model.EndpointRef{ID: "GET /health"},
			SourceRef: &model.SourceLocation{File: "app.go", Line: 1},
		}
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		abort := verify.NewAuditAbort(cancel)

		_, _, err := verify.RunCandidateWithChain(runCtx, chk, cand, &checks.TargetEnv{}, plan, harness, recorder, pool, projectID, abort)
		if err != nil {
			t.Fatalf("RunCandidateWithChain: %v", err)
		}
		if targetHits.Load() != 1 {
			t.Fatalf("target hits on 503 = %d, want 1 (no retry)", targetHits.Load())
		}

		exchanges, err := auditStore.List(ctx, pool, audit.ListFilter{
			ProjectID: projectID,
			Types:     []audit.EventType{audit.TypeHTTPExchange},
		})
		if err != nil || len(exchanges) != 1 {
			t.Fatalf("audit http_exchange count = (%d, %v), want 1", len(exchanges), err)
		}
		var sum map[string]any
		_ = json.Unmarshal(exchanges[0].Summary, &sum)
		if attempt, _ := sum["attempt"].(float64); attempt != 1 {
			t.Fatalf("audit http_exchange attempt = %v, want 1", sum["attempt"])
		}
	})

	t.Run("OutOfScopeAtSendTime", func(t *testing.T) {
		ctx := context.Background()
		pool := newPool(t)
		env := newTestEnvelope(t)
		projectSvc := project.NewService(pool)
		auditStore := audit.NewStore(env)
		authSvc := authctx.NewService(pool, env, projectSvc, nil)
		masker := mask.New(authSvc)
		recorder := audit.NewRecorder(auditStore, masker)
		authSvc.SetAuditor(recorder)

		// Resolver resolves api.internal.example to 10.0.0.5 (not in allowed_internal_cidrs).
		resolver := staticResolver{
			addrs: map[string][]netip.Addr{
				"api.internal.example": {netip.MustParseAddr("10.0.0.5")},
			},
		}
		gate := transport.NewGate(projectSvc.Repository(), recorder, pool, transport.WithResolver(resolver))

		projectID := seedProject(t, pool, projectSvc, project.Metadata{
			Name:                  "chain-dns-rebinding",
			StartURL:              "https://api.internal.example/",
			AllowedAPIDomains:     []string{"api.internal.example"},
			AllowedInternalCIDRs:  []string{},
			RateLimitRPS:          50,
			MaxConcurrency:        4,
			RequestTimeoutSeconds: 10,
		})
		transitionProjectToVerifying(t, projectSvc, projectID)

		gateSender, _ := gate.ForProject(ctx, projectID)
		harness, _ := authSvc.NewHarness(ctx, projectID, gateSender)

		plan := []checks.PlannedRequest{{
			AuthCtx: "anonymous",
			Method:  http.MethodGet,
			URL:     "https://api.internal.example/orders/1",
		}}
		chk := &fakeCheck{
			class: model.VulnClass("bola"),
			verifyFn: func(vCtx context.Context, _ checks.Candidate, _ *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
				req, _ := checks.NewRequest(vCtx, plan[0])
				resp, doErr := send.Do(vCtx, req)
				if resp != nil && resp.Body != nil {
					_ = resp.Body.Close()
				}
				if !errors.Is(doErr, transport.ErrOutOfScope) {
					return checks.VerdictInconclusive, checks.Evidence{}, fmt.Errorf("expected ErrOutOfScope, got %w", doErr)
				}
				return checks.VerdictInconclusive, checks.Evidence{Reasoning: "blocked"}, nil
			},
		}
		cand := checks.Candidate{
			ID:        "c-oos",
			Class:     model.VulnClass("bola"),
			Endpoint:  model.EndpointRef{ID: "GET /orders/{id}"},
			SourceRef: &model.SourceLocation{File: "app.go", Line: 1},
		}
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		abort := verify.NewAuditAbort(cancel)

		res, obs, err := verify.RunCandidateWithChain(runCtx, chk, cand, &checks.TargetEnv{}, plan, harness, recorder, pool, projectID, abort)
		if err != nil {
			t.Fatalf("RunCandidateWithChain: %v", err)
		}
		recs := verify.BuildExchangeRecords(res.Evidence.Exchanges, obs)
		if len(recs) != 1 || recs[0].ErrorKind == nil || *recs[0].ErrorKind != verify.ErrorKindOutOfScope {
			t.Fatalf("expected error_kind=out_of_scope, got %+v", recs)
		}

		decisions, err := auditStore.List(ctx, pool, audit.ListFilter{
			ProjectID: projectID,
			Types:     []audit.EventType{audit.TypeScopeDecision},
		})
		if err != nil || len(decisions) != 1 {
			t.Fatalf("scope_decisions = (%d, %v), want 1", len(decisions), err)
		}
		var sum map[string]any
		_ = json.Unmarshal(decisions[0].Summary, &sum)
		if sum["decision"] != "denied" || sum["reason"] != audit.ReasonInternalAddressBlocked {
			t.Fatalf("unexpected scope_decision summary: %+v", sum)
		}
	})
}
