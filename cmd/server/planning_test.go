package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/investigation"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/plan/plantest"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/static"
)

type stubNamedStep struct{ name string }

func (s stubNamedStep) Name() string                                           { return s.name }
func (s stubNamedStep) Run(context.Context, investigation.PostStepInput) error { return nil }

func TestStartupWiresPlanning(t *testing.T) {
	_, dbURL := testSuite.NewDB(t)
	token := "planning-wiring-token-0123456789abcdefghijklmnop"
	opsPath, _ := writeOperatorsFile(t, "op-1", token)
	env := map[string]string{
		"WK_HTTP_ADDR":          "127.0.0.1:0",
		"WK_DATABASE_URL":       dbURL,
		"WK_OPERATORS_FILE":     opsPath,
		"WK_KEKS":               "k1:" + makeTestKEKB64(19),
		"WK_ACTIVE_KEK_ID":      "k1",
		"WK_BLOB_DIR":           t.TempDir(),
		"WK_INTAKE_SOURCES_DIR": t.TempDir(),
	}

	safeChk := plantest.NewSafe()
	application, err := bootApp(t.Context(), lookupFromMap(env), io.Discard, bootOptions{
		checks: []checks.Check{safeChk},
	})
	if err != nil {
		t.Fatalf("bootApp: %v", err)
	}
	t.Cleanup(func() {
		_ = application.listener.Close()
		application.shutdownResources()
	})

	// 1. Verify verification_planning post step is registered on pipeline (duplicate registration must fail).
	if application.planningStep == nil || application.planningStep.Name() != plan.PostStepName {
		t.Fatalf("planningStep not wired")
	}
	if regErr := application.pipeline.RegisterPostStep(stubNamedStep{name: plan.PostStepName}); regErr == nil {
		t.Fatalf("expected duplicate PostStep error proving %q is registered", plan.PostStepName)
	}

	// 2. Verify unauthenticated requests to both endpoints return 401.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{method: http.MethodGet, path: "/api/v1/projects/x/candidates"},
		{method: http.MethodPost, path: "/api/v1/projects/x/approvals"},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, nil)
		application.echo.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}

	// 3. Verify authenticated unknown project returns 404 (routes mounted properly, not 405).
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{method: http.MethodGet, path: "/api/v1/projects/" + uuid.NewString() + "/candidates"},
		{method: http.MethodPost, path: "/api/v1/projects/" + uuid.NewString() + "/approvals", body: `{"classes":["x_safe"]}`},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+token)
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		application.echo.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("auth unknown %s %s = %d %s, want 404", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// 4. Verify Replanner hook is wired to authContexts and ScopeChecker uses Gate.Precheck.
	ctx := t.Context()
	var proj *project.Project
	if txErr := db.WithTx(ctx, application.pool, func(txCtx context.Context, tx pgx.Tx) error {
		var cErr error
		proj, cErr = application.projects.CreateTx(txCtx, tx, project.Metadata{
			Name:                  "planning-wire-hook",
			StartURL:              "https://api.example.com/",
			AllowedAPIDomains:     []string{"api.example.com"},
			AllowedInternalCIDRs:  []string{},
			RateLimitRPS:          5,
			MaxConcurrency:        2,
			RequestTimeoutSeconds: 30,
		}, "op-1", nil)
		return cErr
	}); txErr != nil {
		t.Fatalf("seed project: %v", txErr)
	}

	if _, trErr := application.projects.Transition(ctx, project.TransitionRequest{
		ProjectID: proj.ID, To: project.StateInvestigating, Actor: "op-1",
	}); trErr != nil {
		t.Fatal(trErr)
	}
	m := &model.CanonicalModel{
		Endpoints: []model.Endpoint{{
			ID: "GET /orders/{id}", Method: "GET", PathTemplate: "/orders/{id}",
			Servers: []model.Server{{URL: "https://api.example.com", ResolvedURL: "https://api.example.com", Host: "api.example.com"}},
		}},
	}
	if _, sErr := application.staticRepo.SaveResults(ctx, proj.ID, &static.Results{
		Model: m,
		Run:   static.AnalysisRun{ID: uuid.New(), ProjectID: proj.ID, Status: static.RunStatusSucceeded},
	}); sErr != nil {
		t.Fatal(sErr)
	}
	if _, cErr := application.candidateRepo.SaveCandidates(ctx, proj.ID, []checks.Candidate{{
		ID: "c-1", Class: plantest.ClassSafe, Endpoint: model.EndpointRef{ID: "GET /orders/{id}"},
		SourceRef: &model.SourceLocation{File: "app.go", Line: 1}, Rationale: "test", Tentative: model.SeverityMedium,
	}}, nil); cErr != nil {
		t.Fatal(cErr)
	}
	if _, trErr := application.projects.Transition(ctx, project.TransitionRequest{
		ProjectID: proj.ID, To: project.StateAwaitingApproval, Actor: project.SystemActor,
	}); trErr != nil {
		t.Fatal(trErr)
	}

	// Registering an auth context in awaiting_approval triggers Replanner and generates plan via Gate.Precheck!
	if _, regErr := application.authContexts.Register(ctx, proj.ID, "op-1", authctx.RegisterInput{
		Name:   "userA",
		Kind:   authctx.KindBearer,
		Secret: authctx.NewSecretString("wired-secret-token-1"),
	}); regErr != nil {
		t.Fatalf("register userA: %v", regErr)
	}

	pl, ok, pErr := application.planRepo.Get(ctx, nil, proj.ID, "c-1")
	if pErr != nil || !ok || !pl.Approvable || pl.PlanHash == "" {
		t.Fatalf("expected Replanner to persist approvable plan via Gate.Precheck, got ok=%t pl=%+v err=%v", ok, pl, pErr)
	}
	if time.Since(pl.PlannedAt) > time.Minute {
		t.Fatalf("unexpected PlannedAt: %v", pl.PlannedAt)
	}
}
