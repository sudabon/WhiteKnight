package approval_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/approval"
	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/crypto"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/plan/plantest"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/server"
	"github.com/sudabon/whiteknight/internal/static"
)

func newTestEnvelope(t *testing.T) *crypto.Envelope {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 31)
	}
	prov, err := crypto.NewStaticKeyProvider(map[string][]byte{"k1": key}, "k1")
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	return crypto.NewEnvelope(prov)
}

func newTestAuthenticator(t *testing.T, opID string) (*auth.Authenticator, string) {
	t.Helper()
	tok, hashHex, err := auth.GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	var sum [32]byte
	for i := range 32 {
		var b byte
		for j := range 2 {
			ch := hashHex[i*2+j]
			b <<= 4
			switch {
			case ch >= '0' && ch <= '9':
				b |= ch - '0'
			case ch >= 'a' && ch <= 'f':
				b |= ch - 'a' + 10
			}
		}
		sum[i] = b
	}
	authenticator, err := auth.NewAuthenticator([]config.Operator{{ID: opID, TokenSHA256: sum}})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	return authenticator, tok
}

type failingSecretSource struct {
	err error
}

func (f failingSecretSource) Secrets(context.Context, uuid.UUID) ([]string, error) {
	return nil, f.err
}

func TestCandidateView(t *testing.T) {
	ctx := context.Background()

	t.Run("ordering_not_planned_warnings_and_object_types", func(t *testing.T) {
		pool := newPool(t)
		env := newTestEnvelope(t)
		projectSvc := project.NewService(pool)
		authSvc := authctx.NewService(pool, env, projectSvc, nil)
		recorder := audit.NewRecorder(audit.NewStore(env), mask.New(authSvc))
		authSvc.SetAuditor(recorder)

		projectID := seedProject(t, pool, projectSvc)

		if _, err := authSvc.Register(ctx, projectID, "op-1", authctx.RegisterInput{
			Name:           "userA",
			Kind:           authctx.KindBearer,
			Secret:         authctx.NewSecretString("secret-token-A"),
			KnownObjectIDs: map[string][]string{"order": {"ord-1"}},
		}); err != nil {
			t.Fatalf("register userA: %v", err)
		}
		if _, err := authSvc.Register(ctx, projectID, "op-1", authctx.RegisterInput{
			Name:           "userB",
			Kind:           authctx.KindBearer,
			Secret:         authctx.NewSecretString("secret-token-B"),
			KnownObjectIDs: map[string][]string{},
		}); err != nil {
			t.Fatalf("register userB: %v", err)
		}

		// Transition to investigating to save static results and candidates.
		if _, err := projectSvc.Transition(ctx, project.TransitionRequest{
			ProjectID: projectID,
			To:        project.StateInvestigating,
			Actor:     "op-1",
		}); err != nil {
			t.Fatal(err)
		}

		m := &model.CanonicalModel{
			Endpoints: []model.Endpoint{
				{ID: "GET /orders/{id}", Method: "GET", PathTemplate: "/orders/{id}"},
				{ID: "DELETE /orders/{id}", Method: "DELETE", PathTemplate: "/orders/{id}"},
			},
			Objects: []model.ObjectType{
				{
					Kind:         "order",
					IDField:      "id",
					IDParams:     []model.EndpointParamRef{{EndpointID: "GET /orders/{id}", Param: "id"}},
					OwnerFields:  []string{"owner_id"},
					TenantFields: []string{},
					Confidence:   model.ConfidenceHigh,
				},
			},
			Warnings: []model.Warning{
				{Code: "norm_warn", Message: "normalization notice", Location: "#/paths"},
			},
		}

		staticRepo := static.NewRepository(pool)
		saved, err := staticRepo.SaveResults(ctx, projectID, &static.Results{
			Model: m,
			Run:   static.AnalysisRun{ID: uuid.New(), ProjectID: projectID, Status: static.RunStatusSucceeded},
			Warnings: []static.Warning{
				{Code: static.WarnRouteNotInOpenAPI, Message: "unmatched route", File: "routes.go", Line: 12},
				{Code: static.WarnEndpointWithoutHandler, Message: "missing handler", EndpointID: "DELETE /orders/{id}"},
			},
		})
		if err != nil || !saved {
			t.Fatalf("SaveResults: saved=%t err=%v", saved, err)
		}

		// Insert candidates out of order to verify ordering by (class, endpoint_id, source_file, source_line, id).
		insertCand := func(id, class, ep, file string, line int) {
			t.Helper()
			if _, execErr := pool.Exec(ctx, `
				INSERT INTO candidates (
					project_id, id, class, endpoint_id, source_file, source_line,
					discriminator, rationale, tentative_severity, rule_ids
				) VALUES ($1, $2, $3, $4, $5, $6, '', 'rationale', 'high', '{}')`,
				projectID, id, class, ep, file, line,
			); execErr != nil {
				t.Fatalf("insert candidate %s: %v", id, execErr)
			}
		}
		insertCand("c-4", "x_safe", "GET /orders/{id}", "b.go", 20)
		insertCand("c-2", "x_safe", "GET /orders/{id}", "a.go", 30)
		insertCand("c-1", "x_safe", "GET /orders/{id}", "a.go", 10)
		insertCand("c-3", "x_destructive", "DELETE /orders/{id}", "z.go", 5)

		// Add a candidate_rejected warning.
		if _, execErr := pool.Exec(ctx, `
			INSERT INTO investigation_warnings (project_id, code, message, file, line, endpoint_id, detail)
			VALUES ($1, $2, 'rejected candidate', 'bad.go', 99, 'GET /orders/{id}', '{}'::jsonb)`,
			projectID, static.WarnCandidateRejected,
		); execErr != nil {
			t.Fatal(execErr)
		}

		// Save plan for c-1 only; leave c-2/c-3/c-4 without plan rows to test not_planned.
		planRepo := plan.NewRepository(pool)
		reqs := []checks.PlannedRequest{{
			AuthCtx: "userA",
			Method:  "GET",
			URL:     "https://api.example.com/orders/ord-1",
			Note:    "test req",
		}}
		creds := []plan.CredBinding{{
			AuthCtx: "userA",
			Headers: []plan.HeaderDisplay{{Name: "Authorization", Value: "Bearer {{auth:userA}}"}},
		}}
		h1, err := plan.Hash(reqs, creds)
		if err != nil {
			t.Fatal(err)
		}
		if uErr := planRepo.UpsertTx(ctx, nil, plan.PlanResult{
			ProjectID:   projectID,
			CandidateID: "c-1",
			Approvable:  true,
			Destructive: false,
			BaseURL:     "https://api.example.com",
			Requests:    reqs,
			Credentials: creds,
			PlanHash:    h1,
			PlannedAt:   time.Now().UTC(),
		}); uErr != nil {
			t.Fatal(uErr)
		}

		// Transition to failed (simulating failure before all plans were saved).
		if _, trErr := projectSvc.Transition(ctx, project.TransitionRequest{
			ProjectID: projectID,
			To:        project.StateFailed,
			Actor:     project.SystemActor,
			Failure:   &project.Failure{Code: "post_step_failed", Message: "boom"},
		}); trErr != nil {
			t.Fatal(trErr)
		}

		reg, err := checks.NewRegistry(plantest.NewSafe(), plantest.NewDestructive())
		if err != nil {
			t.Fatal(err)
		}
		vb := approval.NewViewBuilder(pool, planRepo, approval.NewRepository(pool), authSvc, mask.New(authSvc), reg)

		resp, err := vb.Build(ctx, projectID)
		if err != nil {
			t.Fatalf("Build: %v", err)
		}

		// Check candidate ordering: x_destructive (c-3) < x_safe (c-1 a.go:10, c-2 a.go:30, c-4 b.go:20).
		gotOrder := make([]string, len(resp.Candidates))
		for i, c := range resp.Candidates {
			gotOrder[i] = c.ID
		}
		wantOrder := []string{"c-3", "c-1", "c-2", "c-4"}
		for i := range wantOrder {
			if gotOrder[i] != wantOrder[i] {
				t.Fatalf("candidate order = %v, want %v", gotOrder, wantOrder)
			}
		}

		// c-3 has no plan row -> not_planned, destructive=true from registry.
		if resp.Candidates[0].Approvable || resp.Candidates[0].UnapprovableReason == nil ||
			resp.Candidates[0].UnapprovableReason.Code != plan.ReasonNotPlanned {
			t.Fatalf("c-3 expected not_planned, got %+v", resp.Candidates[0])
		}
		if !resp.Candidates[0].Destructive {
			t.Fatalf("c-3 expected destructive=true from registry")
		}

		// Warnings: normalization -> static_analysis (2) -> investigation (1).
		if len(resp.Warnings) != 4 {
			t.Fatalf("len(warnings) = %d, want 4: %+v", len(resp.Warnings), resp.Warnings)
		}
		if resp.Warnings[0].Source != approval.WarningSourceNormalization {
			t.Errorf("warnings[0].Source = %q", resp.Warnings[0].Source)
		}
		if resp.Warnings[1].Code != static.WarnRouteNotInOpenAPI || resp.Warnings[1].Source != approval.WarningSourceStaticAnalysis {
			t.Errorf("warnings[1] = %+v", resp.Warnings[1])
		}
		if resp.Warnings[2].Code != static.WarnEndpointWithoutHandler || resp.Warnings[2].Source != approval.WarningSourceStaticAnalysis {
			t.Errorf("warnings[2] = %+v", resp.Warnings[2])
		}
		if resp.Warnings[3].Code != static.WarnCandidateRejected || resp.Warnings[3].Source != approval.WarningSourceInvestigation {
			t.Errorf("warnings[3] = %+v", resp.Warnings[3])
		}

		// object_types: order hinted_by ["userA"].
		if len(resp.ObjectTypes) != 1 || resp.ObjectTypes[0].Kind != "order" {
			t.Fatalf("object_types = %+v", resp.ObjectTypes)
		}
		if len(resp.ObjectTypes[0].HintedBy) != 1 || resp.ObjectTypes[0].HintedBy[0] != "userA" {
			t.Fatalf("hinted_by = %v, want [userA]", resp.ObjectTypes[0].HintedBy)
		}
	})

	t.Run("zero_object_types_returns_empty_slice", func(t *testing.T) {
		pool := newPool(t)
		env := newTestEnvelope(t)
		projectSvc := project.NewService(pool)
		authSvc := authctx.NewService(pool, env, projectSvc, nil)
		projectID := seedProject(t, pool, projectSvc)

		if _, err := projectSvc.Transition(ctx, project.TransitionRequest{
			ProjectID: projectID, To: project.StateInvestigating, Actor: "op-1",
		}); err != nil {
			t.Fatal(err)
		}
		staticRepo := static.NewRepository(pool)
		if _, err := staticRepo.SaveResults(ctx, projectID, &static.Results{
			Model: &model.CanonicalModel{Endpoints: []model.Endpoint{}, Objects: []model.ObjectType{}},
			Run:   static.AnalysisRun{ID: uuid.New(), ProjectID: projectID, Status: static.RunStatusSucceeded},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := projectSvc.Transition(ctx, project.TransitionRequest{
			ProjectID: projectID, To: project.StateAwaitingApproval, Actor: project.SystemActor,
		}); err != nil {
			t.Fatal(err)
		}

		vb := approval.NewViewBuilder(pool, plan.NewRepository(pool), approval.NewRepository(pool), authSvc, mask.New(authSvc), nil)
		resp, err := vb.Build(ctx, projectID)
		if err != nil {
			t.Fatal(err)
		}
		if resp.ObjectTypes == nil || len(resp.ObjectTypes) != 0 {
			t.Fatalf("ObjectTypes = %#v, want non-nil empty slice", resp.ObjectTypes)
		}
		raw, err := json.Marshal(resp)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"object_types":[]`) {
			t.Fatalf("expected object_types:[], got %s", raw)
		}
	})
}

func TestGetCandidatesAPI(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	env := newTestEnvelope(t)
	projectSvc := project.NewService(pool)
	authSvc := authctx.NewService(pool, env, projectSvc, nil)
	recorder := audit.NewRecorder(audit.NewStore(env), mask.New(authSvc))
	authSvc.SetAuditor(recorder)

	planRepo := plan.NewRepository(pool)
	appRepo := approval.NewRepository(pool)
	reg, err := checks.NewRegistry(plantest.NewSafe())
	if err != nil {
		t.Fatal(err)
	}

	authenticator, opToken := newTestAuthenticator(t, "op-1")
	vb := approval.NewViewBuilder(pool, planRepo, appRepo, authSvc, mask.New(authSvc), reg)
	svc := approval.NewService(pool, projectSvc, planRepo, appRepo, recorder, reg)
	h := approval.NewHandler(vb, svc)

	e := server.New(server.Deps{
		Auth: authenticator,
		DB:   pool,
		RegisterRoutes: []func(*echo.Group){
			h.RegisterRoutes,
		},
	})

	const secret = "secret-token-A"
	projectID := seedProject(t, pool, projectSvc)
	if _, regErr := authSvc.Register(ctx, projectID, "op-1", authctx.RegisterInput{
		Name:   "userA",
		Kind:   authctx.KindBearer,
		Secret: authctx.NewSecretString(secret),
	}); regErr != nil {
		t.Fatal(regErr)
	}

	// Unauthenticated -> 401.
	t.Run("unauthenticated_401", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/projects/"+projectID.String()+"/candidates", nil)
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	})

	// Missing project -> 404 not_found.
	t.Run("not_found_404", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/projects/"+uuid.NewString()+"/candidates", nil)
		req.Header.Set("Authorization", "Bearer "+opToken)
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"not_found"`) {
			t.Fatalf("status=%d body=%s, want 404 not_found", rec.Code, rec.Body.String())
		}
	})

	// Investigating -> 409 invalid_state.
	if _, trErr := projectSvc.Transition(ctx, project.TransitionRequest{
		ProjectID: projectID, To: project.StateInvestigating, Actor: "op-1",
	}); trErr != nil {
		t.Fatal(trErr)
	}
	t.Run("investigating_409", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/projects/"+projectID.String()+"/candidates", nil)
		req.Header.Set("Authorization", "Bearer "+opToken)
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"invalid_state"`) {
			t.Fatalf("status=%d body=%s, want 409 invalid_state", rec.Code, rec.Body.String())
		}
	})

	// Seed candidate + plan and transition to awaiting_approval.
	seedCandidate(t, pool, projectID, "c-1", "x_safe", "GET /orders/1")
	reqs := []checks.PlannedRequest{{
		AuthCtx: "userA",
		Method:  "POST",
		URL:     "https://api.example.com/orders",
		Body:    []byte(`{"leaked":"` + secret + `"}`),
		Note:    "probe",
	}}
	creds := []plan.CredBinding{{
		AuthCtx: "userA",
		Headers: []plan.HeaderDisplay{{Name: "Authorization", Value: "Bearer {{auth:userA}}"}},
	}}
	h1, err := plan.Hash(reqs, creds)
	if err != nil {
		t.Fatal(err)
	}
	if uErr := planRepo.UpsertTx(ctx, nil, plan.PlanResult{
		ProjectID:   projectID,
		CandidateID: "c-1",
		Approvable:  true,
		Destructive: false,
		BaseURL:     "https://api.example.com",
		Requests:    reqs,
		Credentials: creds,
		PlanHash:    h1,
		PlannedAt:   time.Now().UTC(),
	}); uErr != nil {
		t.Fatal(uErr)
	}
	if _, trErr := projectSvc.Transition(ctx, project.TransitionRequest{
		ProjectID: projectID, To: project.StateAwaitingApproval, Actor: project.SystemActor,
	}); trErr != nil {
		t.Fatal(trErr)
	}

	t.Run("awaiting_approval_200_and_no_secret_leak", func(t *testing.T) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/projects/"+projectID.String()+"/candidates", nil)
		req.Header.Set("Authorization", "Bearer "+opToken)
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s, want 200", rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if strings.Contains(body, secret) {
			t.Fatalf("response body leaked secret %q: %s", secret, body)
		}
		var parsed approval.CandidatesResponse
		if uErr := json.Unmarshal(rec.Body.Bytes(), &parsed); uErr != nil {
			t.Fatalf("unmarshal response: %v", uErr)
		}
		if len(parsed.Candidates) != 1 {
			t.Fatalf("len(candidates) = %d, want 1", len(parsed.Candidates))
		}
		c0 := parsed.Candidates[0]
		if !c0.Approvable || c0.Plan == nil || c0.Plan.PlanHash != h1 || len(c0.Plan.Requests) != 1 {
			t.Fatalf("unexpected candidate plan: %+v", c0)
		}
		if c0.Approval.Status != approval.StatusNone {
			t.Fatalf("approval status = %q, want none", c0.Approval.Status)
		}
	})

	t.Run("masker_failure_returns_500", func(t *testing.T) {
		failVB := approval.NewViewBuilder(pool, planRepo, appRepo, authSvc, mask.New(failingSecretSource{err: errors.New("kms down")}), reg)
		failH := approval.NewHandler(failVB, svc)
		failEcho := server.New(server.Deps{
			Auth:           authenticator,
			DB:             pool,
			RegisterRoutes: []func(*echo.Group){failH.RegisterRoutes},
		})
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/projects/"+projectID.String()+"/candidates", nil)
		req.Header.Set("Authorization", "Bearer "+opToken)
		failEcho.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status=%d, want 500", rec.Code)
		}
	})
}
