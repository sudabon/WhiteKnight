package approval_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/approval"
	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/plan/plantest"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/server"
)

type failingAuditor struct {
	err error
}

func (f failingAuditor) RecordApproval(context.Context, audit.DBTX, audit.ApprovalInput) (uuid.UUID, error) {
	return uuid.Nil, f.err
}

func TestApprovalsAPI(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	env := newTestEnvelope(t)
	projectSvc := project.NewService(pool)
	authSvc := authctx.NewService(pool, env, projectSvc, nil)
	auditStore := audit.NewStore(env)
	recorder := audit.NewRecorder(auditStore, mask.New(authSvc))
	authSvc.SetAuditor(recorder)
	projectSvc.AddTransitionHook(audit.NewTransitionHook(recorder))

	planRepo := plan.NewRepository(pool)
	appRepo := approval.NewRepository(pool)
	reg, err := checks.NewRegistry(plantest.NewSafe(), plantest.NewDestructive())
	if err != nil {
		t.Fatal(err)
	}

	authenticator, opToken := newTestAuthenticator(t, "op-1")
	vb := approval.NewViewBuilder(pool, planRepo, appRepo, authSvc, mask.New(authSvc), reg)
	svc := approval.NewService(pool, projectSvc, planRepo, appRepo, recorder, reg)
	h := approval.NewHandler(vb, svc)

	e := server.New(server.Deps{
		Auth:           authenticator,
		DB:             pool,
		RegisterRoutes: []func(*echo.Group){h.RegisterRoutes},
	})

	setupProject := func(t *testing.T) (uuid.UUID, string, string) {
		t.Helper()
		pid := seedProject(t, pool, projectSvc)
		if _, trErr := projectSvc.Transition(ctx, project.TransitionRequest{
			ProjectID: pid, To: project.StateInvestigating, Actor: "op-1",
		}); trErr != nil {
			t.Fatal(trErr)
		}
		seedCandidate(t, pool, pid, "c-1", "x_safe", "GET /orders/1")
		seedCandidate(t, pool, pid, "c-2", "x_destructive", "DELETE /orders/1")
		seedCandidate(t, pool, pid, "c-3", "x_safe", "GET /orders/2")
		seedCandidate(t, pool, pid, "c-4", "x_safe", "GET /orders/3")

		r1 := []checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: "https://api.example.com/orders/1", Note: "r1"}}
		r2 := []checks.PlannedRequest{{AuthCtx: "anonymous", Method: "DELETE", URL: "https://api.example.com/orders/1", Note: "r2"}}
		r4 := []checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: "https://api.example.com/orders/3", Note: "r4"}}
		h1, _ := plan.Hash(r1, nil)
		h2, _ := plan.Hash(r2, nil)
		h4, _ := plan.Hash(r4, nil)

		now := time.Now().UTC()
		for _, pl := range []plan.PlanResult{
			{ProjectID: pid, CandidateID: "c-1", Approvable: true, Destructive: false, BaseURL: "https://api.example.com", Requests: r1, PlanHash: h1, PlannedAt: now},
			{ProjectID: pid, CandidateID: "c-2", Approvable: true, Destructive: true, BaseURL: "https://api.example.com", Requests: r2, PlanHash: h2, PlannedAt: now},
			{ProjectID: pid, CandidateID: "c-3", Approvable: false, Destructive: false, UnapprovableCode: plan.ReasonNotPlannable, UnapprovableMessage: "missing hints", PlannedAt: now},
			{ProjectID: pid, CandidateID: "c-4", Approvable: true, Destructive: false, BaseURL: "https://api.example.com", Requests: r4, PlanHash: h4, PlannedAt: now},
		} {
			if uErr := planRepo.UpsertTx(ctx, nil, pl); uErr != nil {
				t.Fatal(uErr)
			}
		}
		if _, trErr := projectSvc.Transition(ctx, project.TransitionRequest{
			ProjectID: pid, To: project.StateAwaitingApproval, Actor: project.SystemActor,
		}); trErr != nil {
			t.Fatal(trErr)
		}
		return pid, h1, h2
	}

	postApproval := func(pid uuid.UUID, body string, withAuth bool) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/projects/"+pid.String()+"/approvals", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if withAuth {
			req.Header.Set("Authorization", "Bearer "+opToken)
		}
		e.ServeHTTP(rec, req)
		return rec
	}

	t.Run("class_approval_skips_destructive_and_unapprovable", func(t *testing.T) {
		pid, _, _ := setupProject(t)
		rec := postApproval(pid, `{"classes":["x_safe","x_destructive"]}`, true)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp approval.ApproveResponse
		if uErr := json.Unmarshal(rec.Body.Bytes(), &resp); uErr != nil {
			t.Fatal(uErr)
		}
		if len(resp.Approved) != 2 || resp.ApprovedTotal != 2 {
			t.Fatalf("approved=%+v total=%d, want 2", resp.Approved, resp.ApprovedTotal)
		}
		skippedByID := map[string]string{}
		for _, s := range resp.Skipped {
			skippedByID[s.CandidateID] = s.Reason
		}
		if skippedByID["c-2"] == "" {
			t.Errorf("expected destructive c-2 in skipped, got %+v", resp.Skipped)
		}
		if skippedByID["c-3"] != plan.ReasonNotPlannable {
			t.Errorf("expected unapprovable c-3 in skipped with not_plannable, got %+v", resp.Skipped)
		}
	})

	t.Run("destructive_individual_approval_and_rejections", func(t *testing.T) {
		pid, h1, h2 := setupProject(t)

		// Missing confirm_destructive -> 422 approval_rejected.
		rec := postApproval(pid, `{"candidates":[{"id":"c-2","plan_hash":"`+h2+`"}]}`, true)
		if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), approval.RejectDestructiveConfirmationRequired) {
			t.Fatalf("missing confirm: status=%d body=%s", rec.Code, rec.Body.String())
		}

		// Plan hash mismatch -> 422 approval_rejected.
		rec = postApproval(pid, `{"candidates":[{"id":"c-1","plan_hash":"wrong"}]}`, true)
		if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), approval.RejectPlanHashMismatch) {
			t.Fatalf("hash mismatch: status=%d body=%s", rec.Code, rec.Body.String())
		}

		// Partial invalid (c-1 valid + c-9 missing) rejects entire request; c-1 stays unapproved.
		rec = postApproval(pid, `{"candidates":[{"id":"c-1","plan_hash":"`+h1+`"},{"id":"c-9"}]}`, true)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("partial invalid: status=%d body=%s", rec.Code, rec.Body.String())
		}
		active, _ := appRepo.ListActiveByProject(ctx, nil, pid)
		if len(active) != 0 {
			t.Fatalf("expected 0 active approvals after rejected batch, got %d", len(active))
		}

		// Destructive with hash + confirm -> 200 and recorded as destructive_confirmed=true.
		rec = postApproval(pid, `{"candidates":[{"id":"c-2","plan_hash":"`+h2+`","confirm_destructive":true}]}`, true)
		if rec.Code != http.StatusOK {
			t.Fatalf("destructive approve: status=%d body=%s", rec.Code, rec.Body.String())
		}
		states, err := appRepo.ListStatesByProject(ctx, nil, pid)
		if err != nil {
			t.Fatal(err)
		}
		if states["c-2"].Status != approval.StatusApproved || !states["c-2"].Active.DestructiveConfirmed {
			t.Fatalf("c-2 state = %+v, want approved with destructive_confirmed=true", states["c-2"])
		}
	})

	t.Run("idempotency_additive_and_audit_event", func(t *testing.T) {
		pid, h1, _ := setupProject(t)

		// First approval of c-1.
		rec1 := postApproval(pid, `{"candidates":[{"id":"c-1","plan_hash":"`+h1+`"}]}`, true)
		if rec1.Code != http.StatusOK {
			t.Fatalf("first approve: status=%d body=%s", rec1.Code, rec1.Body.String())
		}

		// Second identical approval -> unchanged, no second audit event.
		rec2 := postApproval(pid, `{"candidates":[{"id":"c-1","plan_hash":"`+h1+`"}]}`, true)
		if rec2.Code != http.StatusOK {
			t.Fatalf("second approve: status=%d body=%s", rec2.Code, rec2.Body.String())
		}
		var resp2 approval.ApproveResponse
		if uErr := json.Unmarshal(rec2.Body.Bytes(), &resp2); uErr != nil {
			t.Fatal(uErr)
		}
		if len(resp2.Approved) != 0 || len(resp2.Unchanged) != 1 || resp2.Unchanged[0] != "c-1" || resp2.ApprovedTotal != 1 {
			t.Fatalf("second response = %+v", resp2)
		}

		events, err := auditStore.List(ctx, pool, audit.ListFilter{ProjectID: pid, Types: []audit.EventType{audit.TypeApproval}})
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 1 {
			t.Fatalf("approval audit events = %d, want 1", len(events))
		}
		if events[0].Actor != audit.Operator("op-1") {
			t.Fatalf("actor = %+v, want op-1", events[0].Actor)
		}
		if !strings.Contains(string(events[0].Detail), `"granted"`) || !strings.Contains(string(events[0].Detail), h1) {
			t.Fatalf("audit detail = %s, want granted and %s", events[0].Detail, h1)
		}

		// Additive approval of c-4 -> approved_total becomes 2.
		rec3 := postApproval(pid, `{"candidates":[{"id":"c-4"}]}`, true)
		if rec3.Code != http.StatusOK {
			t.Fatalf("additive approve: status=%d body=%s", rec3.Code, rec3.Body.String())
		}
		var resp3 approval.ApproveResponse
		if uErr := json.Unmarshal(rec3.Body.Bytes(), &resp3); uErr != nil {
			t.Fatal(uErr)
		}
		if resp3.ApprovedTotal != 2 {
			t.Fatalf("approved_total = %d, want 2", resp3.ApprovedTotal)
		}
	})

	t.Run("verifying_409_and_unauthenticated_401", func(t *testing.T) {
		pid, h1, _ := setupProject(t)

		rec401 := postApproval(pid, `{"candidates":[{"id":"c-1","plan_hash":"`+h1+`"}]}`, false)
		if rec401.Code != http.StatusUnauthorized {
			t.Fatalf("unauth status = %d, want 401", rec401.Code)
		}

		if _, trErr := projectSvc.Transition(ctx, project.TransitionRequest{
			ProjectID: pid, To: project.StateVerifying, Actor: "op-1",
		}); trErr != nil {
			t.Fatal(trErr)
		}
		rec409 := postApproval(pid, `{"candidates":[{"id":"c-1","plan_hash":"`+h1+`"}]}`, true)
		if rec409.Code != http.StatusConflict || !strings.Contains(rec409.Body.String(), apierr.CodeInvalidState) {
			t.Fatalf("verifying status=%d body=%s, want 409 invalid_state", rec409.Code, rec409.Body.String())
		}
	})
}

func TestApprovalAuditFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	projectSvc := project.NewService(pool)
	planRepo := plan.NewRepository(pool)
	appRepo := approval.NewRepository(pool)
	reg, err := checks.NewRegistry(plantest.NewSafe())
	if err != nil {
		t.Fatal(err)
	}

	pid := seedProject(t, pool, projectSvc)
	if _, trErr := projectSvc.Transition(ctx, project.TransitionRequest{
		ProjectID: pid, To: project.StateInvestigating, Actor: "op-1",
	}); trErr != nil {
		t.Fatal(trErr)
	}
	seedCandidate(t, pool, pid, "c-1", "x_safe", "GET /items")
	reqs := []checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: "https://api.example.com/items", Note: "n"}}
	h1, _ := plan.Hash(reqs, nil)
	if uErr := planRepo.UpsertTx(ctx, nil, plan.PlanResult{
		ProjectID: pid, CandidateID: "c-1", Approvable: true, BaseURL: "https://api.example.com",
		Requests: reqs, PlanHash: h1, PlannedAt: time.Now().UTC(),
	}); uErr != nil {
		t.Fatal(uErr)
	}
	if _, trErr := projectSvc.Transition(ctx, project.TransitionRequest{
		ProjectID: pid, To: project.StateAwaitingApproval, Actor: project.SystemActor,
	}); trErr != nil {
		t.Fatal(trErr)
	}

	svc := approval.NewService(pool, projectSvc, planRepo, appRepo, failingAuditor{err: errors.New("audit down")}, reg)
	_, err = svc.Approve(ctx, pid, "op-1", approval.ApprovalRequest{
		Candidates: []approval.CandidateApprovalInput{{ID: "c-1", PlanHash: h1}},
	})
	if err == nil {
		t.Fatal("expected error when auditor fails")
	}

	states, err := appRepo.ListStatesByProject(ctx, nil, pid)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := states["c-1"]; exists {
		t.Fatalf("expected c-1 to remain unapproved after rollback, got %+v", states["c-1"])
	}
}

func TestApprovalVsVerifyTransition(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	env := newTestEnvelope(t)
	projectSvc := project.NewService(pool)
	authSvc := authctx.NewService(pool, env, projectSvc, nil)
	recorder := audit.NewRecorder(audit.NewStore(env), mask.New(authSvc))
	authSvc.SetAuditor(recorder)
	projectSvc.AddTransitionHook(audit.NewTransitionHook(recorder))

	planRepo := plan.NewRepository(pool)
	appRepo := approval.NewRepository(pool)
	reg, err := checks.NewRegistry(plantest.NewSafe())
	if err != nil {
		t.Fatal(err)
	}
	svc := approval.NewService(pool, projectSvc, planRepo, appRepo, recorder, reg)

	reqs := []checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: "https://api.example.com/items", Note: "n"}}
	h1, _ := plan.Hash(reqs, nil)

	const iterations = 100
	for range iterations {
		pid := seedProject(t, pool, projectSvc)
		if _, trErr := projectSvc.Transition(ctx, project.TransitionRequest{
			ProjectID: pid, To: project.StateInvestigating, Actor: "op-1",
		}); trErr != nil {
			t.Fatal(trErr)
		}
		seedCandidate(t, pool, pid, "c-1", "x_safe", "GET /items")
		if uErr := planRepo.UpsertTx(ctx, nil, plan.PlanResult{
			ProjectID: pid, CandidateID: "c-1", Approvable: true, BaseURL: "https://api.example.com",
			Requests: reqs, PlanHash: h1, PlannedAt: time.Now().UTC(),
		}); uErr != nil {
			t.Fatal(uErr)
		}
		if _, trErr := projectSvc.Transition(ctx, project.TransitionRequest{
			ProjectID: pid, To: project.StateAwaitingApproval, Actor: project.SystemActor,
		}); trErr != nil {
			t.Fatal(trErr)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		var approveErr, transErr error

		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, approveErr = svc.Approve(ctx, pid, "op-1", approval.ApprovalRequest{
				Candidates: []approval.CandidateApprovalInput{{ID: "c-1", PlanHash: h1}},
			})
		}()
		go func() {
			defer wg.Done()
			<-start
			_, transErr = projectSvc.Transition(ctx, project.TransitionRequest{
				ProjectID: pid,
				From:      []project.State{project.StateAwaitingApproval},
				To:        project.StateVerifying,
				Actor:     "op-1",
			})
		}()
		close(start)
		wg.Wait()

		if transErr != nil {
			t.Fatalf("verify transition unexpectedly failed: %v", transErr)
		}

		active, err := appRepo.ListActiveByProject(ctx, nil, pid)
		if err != nil {
			t.Fatal(err)
		}

		if approveErr == nil {
			// Approval won first, then transition committed.
			if len(active) != 1 {
				t.Fatalf("approval succeeded but active count = %d, want 1", len(active))
			}
		} else {
			// Transition won first -> approval MUST be ErrInvalidState (409) and 0 approvals stored.
			var invErr *approval.ErrInvalidState
			if !errors.As(approveErr, &invErr) {
				t.Fatalf("approval err = %v, want *approval.ErrInvalidState", approveErr)
			}
			if len(active) != 0 {
				t.Fatalf("approval rejected after transition, yet active count = %d", len(active))
			}
		}
	}
}
