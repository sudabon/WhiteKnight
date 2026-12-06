package approval_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/approval"
	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/plan/plantest"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/server"
	"github.com/sudabon/whiteknight/internal/static"
)

func newAllowAllTestScope(allowedHosts ...string) plan.ScopeChecker {
	allowed := make(map[string]bool, len(allowedHosts))
	for _, h := range allowedHosts {
		allowed[strings.ToLower(h)] = true
	}
	return plan.ScopeCheckerFunc(func(_ context.Context, _ uuid.UUID, rawURL string) (bool, string, error) {
		u, err := url.Parse(rawURL)
		if err != nil {
			return false, "invalid_url", nil
		}
		if allowed[strings.ToLower(u.Hostname())] {
			return true, "", nil
		}
		return false, "host_not_allowed", nil
	})
}

func TestReplan(t *testing.T) {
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

	// Custom test check whose plan depends on registered auth contexts:
	// - GET /orders/{id} (c-1): requires userA & userB; also includes admin if present.
	// - GET /unplannable/{id} (c-3): requires userB; otherwise not plannable.
	// - GET /public (c-5): always uses anonymous only.
	chk := plantest.NewSafe(plantest.Config{
		PlanFn: func(_ context.Context, cand checks.Candidate, target *checks.TargetEnv) ([]checks.PlannedRequest, error) {
			switch cand.Endpoint.ID {
			case "GET /public":
				return []checks.PlannedRequest{{
					AuthCtx: "anonymous",
					Method:  "GET",
					URL:     target.BaseURL.String() + "/public",
					Note:    "public probe",
				}}, nil
			case "GET /orders/{id}":
				_, hasA := target.LookupAuthContext("userA")
				_, hasB := target.LookupAuthContext("userB")
				if !hasA || !hasB {
					return nil, &checks.NotPlannableError{Reason: "order requires userA and userB"}
				}
				reqs := []checks.PlannedRequest{
					{AuthCtx: "userA", Method: "GET", URL: target.BaseURL.String() + "/orders/1", Note: "userA read"},
					{AuthCtx: "userB", Method: "GET", URL: target.BaseURL.String() + "/orders/1", Note: "userB read"},
				}
				if _, hasAdmin := target.LookupAuthContext("admin"); hasAdmin {
					reqs = append(reqs, checks.PlannedRequest{
						AuthCtx: "admin", Method: "GET", URL: target.BaseURL.String() + "/orders/1", Note: "admin read",
					})
				}
				return reqs, nil
			case "GET /unplannable/{id}":
				if _, hasB := target.LookupAuthContext("userB"); !hasB {
					return nil, &checks.NotPlannableError{Reason: "needs userB"}
				}
				return []checks.PlannedRequest{{
					AuthCtx: "userB", Method: "GET", URL: target.BaseURL.String() + "/unplannable/1", Note: "userB probe",
				}}, nil
			default:
				return nil, &checks.NotPlannableError{Reason: "unknown endpoint"}
			}
		},
	})

	reg, err := checks.NewRegistry(chk)
	if err != nil {
		t.Fatal(err)
	}
	planner := plan.NewPlanner(reg, newAllowAllTestScope("api.example.com"))
	replanner := plan.NewReplanner(authSvc, planner, planRepo, appRepo, recorder)
	authSvc.RegisterChangeHook(replanner)

	authOp1, tokOp1 := newTestAuthenticator(t, "op-1")
	authOp2, tokOp2 := newTestAuthenticator(t, "op-2")

	vb := approval.NewViewBuilder(pool, planRepo, appRepo, authSvc, mask.New(authSvc), reg)
	appSvc := approval.NewService(pool, projectSvc, planRepo, appRepo, recorder, reg)
	appHandler := approval.NewHandler(vb, appSvc)
	authHandler := authctx.NewHandler(authSvc)

	eOp1 := server.New(server.Deps{
		Auth: authOp1, DB: pool,
		RegisterRoutes: []func(*echo.Group){appHandler.RegisterRoutes, authHandler.RegisterRoutes},
	})
	eOp2 := server.New(server.Deps{
		Auth: authOp2, DB: pool,
		RegisterRoutes: []func(*echo.Group){appHandler.RegisterRoutes, authHandler.RegisterRoutes},
	})

	doReq := func(e *echo.Echo, tok, method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		e.ServeHTTP(rec, req)
		return rec
	}

	seedModelAndCandidates := func(t *testing.T, pid uuid.UUID) {
		t.Helper()
		if _, trErr := projectSvc.Transition(ctx, project.TransitionRequest{
			ProjectID: pid, To: project.StateInvestigating, Actor: "op-1",
		}); trErr != nil {
			t.Fatal(trErr)
		}
		m := &model.CanonicalModel{
			Endpoints: []model.Endpoint{
				{ID: "GET /orders/{id}", Method: "GET", PathTemplate: "/orders/{id}", Servers: []model.Server{{URL: "https://api.example.com", ResolvedURL: "https://api.example.com", Host: "api.example.com"}}},
				{ID: "GET /unplannable/{id}", Method: "GET", PathTemplate: "/unplannable/{id}", Servers: []model.Server{{URL: "https://api.example.com", ResolvedURL: "https://api.example.com", Host: "api.example.com"}}},
				{ID: "GET /public", Method: "GET", PathTemplate: "/public", Servers: []model.Server{{URL: "https://api.example.com", ResolvedURL: "https://api.example.com", Host: "api.example.com"}}},
			},
		}
		staticRepo := static.NewRepository(pool)
		if _, sErr := staticRepo.SaveResults(ctx, pid, &static.Results{
			Model: m,
			Run:   static.AnalysisRun{ID: uuid.New(), ProjectID: pid, Status: static.RunStatusSucceeded},
		}); sErr != nil {
			t.Fatal(sErr)
		}
		seedCandidate(t, pool, pid, "c-1", "x_safe", "GET /orders/{id}")
		seedCandidate(t, pool, pid, "c-3", "x_safe", "GET /unplannable/{id}")
		seedCandidate(t, pool, pid, "c-5", "x_safe", "GET /public")

		// Generate initial plans using PlanningStep.
		step := plan.NewPlanningStep(projectSvc, authSvc, planner, planRepo)
		if runErr := step.Run(ctx, struct {
			ProjectID  uuid.UUID
			Model      *model.CanonicalModel
			Candidates []checks.Candidate
		}{
			ProjectID: pid,
			Model:     m,
			Candidates: []checks.Candidate{
				{ID: "c-1", Class: plantest.ClassSafe, Endpoint: model.EndpointRef{ID: "GET /orders/{id}"}, SourceRef: &model.SourceLocation{File: "a.go", Line: 1}, Rationale: "r", Tentative: model.SeverityHigh},
				{ID: "c-3", Class: plantest.ClassSafe, Endpoint: model.EndpointRef{ID: "GET /unplannable/{id}"}, SourceRef: &model.SourceLocation{File: "a.go", Line: 2}, Rationale: "r", Tentative: model.SeverityHigh},
				{ID: "c-5", Class: plantest.ClassSafe, Endpoint: model.EndpointRef{ID: "GET /public"}, SourceRef: &model.SourceLocation{File: "a.go", Line: 3}, Rationale: "r", Tentative: model.SeverityHigh},
			},
		}); runErr != nil {
			t.Fatalf("initial PlanningStep: %v", runErr)
		}
		if _, trErr := projectSvc.Transition(ctx, project.TransitionRequest{
			ProjectID: pid, To: project.StateAwaitingApproval, Actor: project.SystemActor,
		}); trErr != nil {
			t.Fatal(trErr)
		}
	}

	t.Run("delete_userB_invalidates_c1_as_became_unapprovable_with_op2_actor", func(t *testing.T) {
		pid := seedProject(t, pool, projectSvc)
		// Register userA and userB in created state (must not create plans yet).
		rec := doReq(eOp1, tokOp1, http.MethodPost, "/api/v1/projects/"+pid.String()+"/auth-contexts",
			`{"name":"userA","kind":"bearer","secret":"secret-token-userA-1","known_object_ids":{"order":["1"]}}`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("register userA: %d %s", rec.Code, rec.Body.String())
		}
		rec = doReq(eOp1, tokOp1, http.MethodPost, "/api/v1/projects/"+pid.String()+"/auth-contexts",
			`{"name":"userB","kind":"bearer","secret":"secret-token-userB-1","known_object_ids":{"order":["2"]}}`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("register userB: %d %s", rec.Code, rec.Body.String())
		}

		// Verify created-state mutation produced 0 plans.
		initialPlans, pErr := planRepo.ListByProject(ctx, nil, pid)
		if pErr != nil || len(initialPlans) != 0 {
			t.Fatalf("created state should have 0 plans, got %d (err=%v)", len(initialPlans), pErr)
		}

		seedModelAndCandidates(t, pid)

		// Approve c-1 and c-5.
		rec = doReq(eOp1, tokOp1, http.MethodPost, "/api/v1/projects/"+pid.String()+"/approvals",
			`{"candidates":[{"id":"c-1"},{"id":"c-5"}]}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("approve c-1,c-5: %d %s", rec.Code, rec.Body.String())
		}

		// op-2 deletes userB via #9 API.
		rec = doReq(eOp2, tokOp2, http.MethodDelete, "/api/v1/projects/"+pid.String()+"/auth-contexts/userB", "")
		if rec.Code != http.StatusNoContent {
			t.Fatalf("delete userB: %d %s", rec.Code, rec.Body.String())
		}

		// Inspect candidates view: c-1 is now unapprovable & invalidated; c-5 stays approved!
		rec = doReq(eOp1, tokOp1, http.MethodGet, "/api/v1/projects/"+pid.String()+"/candidates", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("get candidates: %d %s", rec.Code, rec.Body.String())
		}
		var view approval.CandidatesResponse
		if uErr := json.Unmarshal(rec.Body.Bytes(), &view); uErr != nil {
			t.Fatal(uErr)
		}
		byID := map[string]approval.CandidateItem{}
		for _, c := range view.Candidates {
			byID[c.ID] = c
		}
		if byID["c-1"].Approvable || byID["c-1"].Approval.Status != approval.StatusInvalidated {
			t.Fatalf("c-1 = %+v, want unapprovable & invalidated", byID["c-1"])
		}
		if !byID["c-5"].Approvable || byID["c-5"].Approval.Status != approval.StatusApproved {
			t.Fatalf("c-5 = %+v, want still approved", byID["c-5"])
		}

		// Audit log must have 1 invalidated event by op-2 for c-1 with reason became_unapprovable, and none for c-5.
		events, aErr := auditStore.List(ctx, pool, audit.ListFilter{ProjectID: pid, Types: []audit.EventType{audit.TypeApproval}})
		if aErr != nil {
			t.Fatal(aErr)
		}
		invCount := 0
		for _, ev := range events {
			if strings.Contains(string(ev.Summary), `"invalidated"`) {
				invCount++
				if ev.Actor != audit.Operator("op-2") {
					t.Errorf("invalidated actor = %+v, want op-2", ev.Actor)
				}
				det := string(ev.Detail)
				if !strings.Contains(det, `"c-1"`) || !strings.Contains(det, approval.InvalidationBecameUnapprovable) {
					t.Errorf("invalidated detail = %s", det)
				}
				if strings.Contains(det, `"c-5"`) {
					t.Errorf("c-5 should not have invalidation event: %s", det)
				}
			}
		}
		if invCount != 1 {
			t.Fatalf("invalidated audit count = %d, want 1", invCount)
		}
	})

	t.Run("register_admin_changes_hash_reapprove_succeeds_and_c3_becomes_approvable_none", func(t *testing.T) {
		pid := seedProject(t, pool, projectSvc)
		// Start with only userA so c-3 is unapprovable.
		rec := doReq(eOp1, tokOp1, http.MethodPost, "/api/v1/projects/"+pid.String()+"/auth-contexts",
			`{"name":"userA","kind":"bearer","secret":"secret-token-userA-2"}`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("register userA: %d %s", rec.Code, rec.Body.String())
		}
		seedModelAndCandidates(t, pid)

		// Verify c-3 is initially unapprovable.
		pl3, ok, pErr := planRepo.Get(ctx, nil, pid, "c-3")
		if pErr != nil || !ok || pl3.Approvable {
			t.Fatalf("initial c-3 plan = %+v (ok=%t err=%v), want unapprovable", pl3, ok, pErr)
		}

		// Register userB -> c-3 and c-1 become approvable with status none (not auto-approved).
		rec = doReq(eOp1, tokOp1, http.MethodPost, "/api/v1/projects/"+pid.String()+"/auth-contexts",
			`{"name":"userB","kind":"bearer","secret":"secret-token-userB-2"}`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("register userB: %d %s", rec.Code, rec.Body.String())
		}

		rec = doReq(eOp1, tokOp1, http.MethodGet, "/api/v1/projects/"+pid.String()+"/candidates", "")
		var view approval.CandidatesResponse
		if uErr := json.Unmarshal(rec.Body.Bytes(), &view); uErr != nil {
			t.Fatal(uErr)
		}
		byID := map[string]approval.CandidateItem{}
		for _, c := range view.Candidates {
			byID[c.ID] = c
		}
		if !byID["c-3"].Approvable || byID["c-3"].Approval.Status != approval.StatusNone {
			t.Fatalf("c-3 after userB = %+v, want approvable & none", byID["c-3"])
		}
		h1 := byID["c-1"].Plan.PlanHash

		// Approve c-1 and c-5.
		rec = doReq(eOp1, tokOp1, http.MethodPost, "/api/v1/projects/"+pid.String()+"/approvals",
			`{"candidates":[{"id":"c-1","plan_hash":"`+h1+`"},{"id":"c-5"}]}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("approve c-1,c-5: %d %s", rec.Code, rec.Body.String())
		}

		// Register admin -> c-1 hash changes to h2 and becomes invalidated; c-5 stays approved.
		rec = doReq(eOp1, tokOp1, http.MethodPost, "/api/v1/projects/"+pid.String()+"/auth-contexts",
			`{"name":"admin","kind":"bearer","secret":"secret-token-admin-2"}`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("register admin: %d %s", rec.Code, rec.Body.String())
		}

		rec = doReq(eOp1, tokOp1, http.MethodGet, "/api/v1/projects/"+pid.String()+"/candidates", "")
		view = approval.CandidatesResponse{}
		if uErr := json.Unmarshal(rec.Body.Bytes(), &view); uErr != nil {
			t.Fatal(uErr)
		}
		byID = map[string]approval.CandidateItem{}
		for _, c := range view.Candidates {
			byID[c.ID] = c
		}
		h2 := byID["c-1"].Plan.PlanHash
		if h2 == "" || h2 == h1 {
			t.Fatalf("expected c-1 plan hash to change: h1=%s h2=%s", h1, h2)
		}
		if byID["c-1"].Approval.Status != approval.StatusInvalidated {
			t.Fatalf("c-1 status = %q, want invalidated", byID["c-1"].Approval.Status)
		}
		if byID["c-5"].Approval.Status != approval.StatusApproved {
			t.Fatalf("c-5 status = %q, want approved", byID["c-5"].Approval.Status)
		}

		// Re-approve c-1 with h2 -> status returns to approved.
		rec = doReq(eOp1, tokOp1, http.MethodPost, "/api/v1/projects/"+pid.String()+"/approvals",
			`{"candidates":[{"id":"c-1","plan_hash":"`+h2+`"}]}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("re-approve c-1: %d %s", rec.Code, rec.Body.String())
		}
		states, sErr := appRepo.ListStatesByProject(ctx, nil, pid)
		if sErr != nil {
			t.Fatal(sErr)
		}
		if states["c-1"].Status != approval.StatusApproved || states["c-1"].Active.PlanHash != h2 {
			t.Fatalf("c-1 after re-approve = %+v, want approved with %s", states["c-1"], h2)
		}
	})

	t.Run("replan_timeout_aborts_and_rolls_back", func(t *testing.T) {
		slowPool := newPool(t)
		slowProjSvc := project.NewService(slowPool)
		slowAuthSvc := authctx.NewService(slowPool, env, slowProjSvc, nil)
		slowRec := audit.NewRecorder(audit.NewStore(env), mask.New(slowAuthSvc))
		slowAuthSvc.SetAuditor(slowRec)
		slowPlanRepo := plan.NewRepository(slowPool)
		slowAppRepo := approval.NewRepository(slowPool)

		slowChk := plantest.NewSafe(plantest.Config{
			PlanFn: func(pCtx context.Context, _ checks.Candidate, target *checks.TargetEnv) ([]checks.PlannedRequest, error) {
				select {
				case <-time.After(300 * time.Millisecond):
					return []checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: target.BaseURL.String() + "/items", Note: "slow"}}, nil
				case <-pCtx.Done():
					return nil, pCtx.Err()
				}
			},
		})
		slowReg, rErr := checks.NewRegistry(slowChk)
		if rErr != nil {
			t.Fatal(rErr)
		}
		slowPlanner := plan.NewPlanner(slowReg, newAllowAllTestScope("api.example.com"), plan.WithPlanTimeout(2*time.Second))
		slowReplanner := plan.NewReplanner(slowAuthSvc, slowPlanner, slowPlanRepo, slowAppRepo, slowRec, plan.WithReplanTimeout(50*time.Millisecond))
		slowAuthSvc.RegisterChangeHook(slowReplanner)

		pid := seedProject(t, slowPool, slowProjSvc)
		if _, trErr := slowProjSvc.Transition(ctx, project.TransitionRequest{ProjectID: pid, To: project.StateInvestigating, Actor: "op-1"}); trErr != nil {
			t.Fatal(trErr)
		}
		seedCandidate(t, slowPool, pid, "c-1", "x_safe", "GET /items")
		if _, trErr := slowProjSvc.Transition(ctx, project.TransitionRequest{ProjectID: pid, To: project.StateAwaitingApproval, Actor: project.SystemActor}); trErr != nil {
			t.Fatal(trErr)
		}

		_, regErr := slowAuthSvc.Register(ctx, pid, "op-1", authctx.RegisterInput{
			Name: "admin", Kind: authctx.KindBearer, Secret: authctx.NewSecretString("tok-timeout"),
		})
		if regErr == nil {
			t.Fatal("expected error when replan exceeds WK_REPLAN_TIMEOUT")
		}
		list, lErr := slowAuthSvc.List(ctx, pid)
		if lErr != nil {
			t.Fatal(lErr)
		}
		if len(list) != 0 {
			t.Fatalf("expected auth context registration to be rolled back, got %d contexts", len(list))
		}
	})
}
