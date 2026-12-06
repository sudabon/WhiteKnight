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
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/report"
	"github.com/sudabon/whiteknight/internal/static"
	"github.com/sudabon/whiteknight/internal/verify"
)

func TestReportWiring(t *testing.T) {
	_, dbURL := testSuite.NewDB(t)
	token := "report-wiring-token-0123456789abcdefghijklmnop"
	opsPath, _ := writeOperatorsFile(t, "alice", token)
	env := map[string]string{
		"WK_HTTP_ADDR":          "127.0.0.1:0",
		"WK_DATABASE_URL":       dbURL,
		"WK_OPERATORS_FILE":     opsPath,
		"WK_KEKS":               "k1:" + makeTestKEKB64(31),
		"WK_ACTIVE_KEK_ID":      "k1",
		"WK_BLOB_DIR":           t.TempDir(),
		"WK_INTAKE_SOURCES_DIR": t.TempDir(),
	}

	application, err := bootApp(t.Context(), lookupFromMap(env), io.Discard, bootOptions{})
	if err != nil {
		t.Fatalf("bootApp: %v", err)
	}
	t.Cleanup(func() {
		_ = application.listener.Close()
		application.shutdownResources()
	})

	ctx := t.Context()

	// Create project in created state.
	meta := project.Metadata{
		Name:                  "wiring-shop",
		StartURL:              "https://api.example.com",
		AllowedAPIDomains:     []string{"api.example.com"},
		RateLimitRPS:          1,
		MaxConcurrency:        1,
		RequestTimeoutSeconds: 10,
	}
	var proj *project.Project
	if txErr := db.WithTx(ctx, application.pool, func(txCtx context.Context, tx pgx.Tx) error {
		var createErr error
		proj, createErr = application.projects.CreateTx(txCtx, tx, meta, "alice", nil)
		return createErr
	}); txErr != nil {
		t.Fatalf("create project: %v", txErr)
	}

	// Register auth context (#9) while in created state.
	if _, regErr := application.authContexts.Register(ctx, proj.ID, "alice", authctx.RegisterInput{
		Name:   "userA",
		Kind:   authctx.KindBearer,
		Secret: authctx.NewSecret([]byte("tok-wiring-secret-001")),
	}); regErr != nil {
		t.Fatalf("register authctx: %v", regErr)
	}

	// Transition created -> investigating to persist static results, candidates, plans.
	if _, trErr := application.projects.Transition(ctx, project.TransitionRequest{
		ProjectID: proj.ID,
		To:        project.StateInvestigating,
		Actor:     "alice",
	}); trErr != nil {
		t.Fatalf("transition investigating: %v", trErr)
	}

	canonical := &model.CanonicalModel{
		SpecVersion: "3.0.3",
		Endpoints: []model.Endpoint{
			{
				ID:           "GET /orders/{id}",
				Method:       "GET",
				PathTemplate: "/orders/{id}",
				Handler:      &model.SourceLocation{File: "handler.go", Line: 40},
			},
			{
				ID:           "GET /reports",
				Method:       "GET",
				PathTemplate: "/reports",
			},
		},
	}
	savedStatic, err := application.staticRepo.SaveResults(ctx, proj.ID, &static.Results{
		Model: canonical,
		Run: static.AnalysisRun{
			ID:          uuid.New(),
			ProjectID:   proj.ID,
			ToolVersion: "1.0.0",
			RulesDigest: "abc",
			Status:      static.RunStatusSucceeded,
		},
		Warnings: []static.Warning{
			{Code: "endpoint_without_handler", Message: "no handler matched", EndpointID: "GET /reports"},
		},
	})
	if err != nil || !savedStatic {
		t.Fatalf("SaveResults: saved=%v err=%v", savedStatic, err)
	}

	cands := []checks.Candidate{
		{
			ID:        "bola-order-1",
			Class:     model.ClassBOLA,
			Endpoint:  model.EndpointRef{ID: "GET /orders/{id}"},
			SourceRef: &model.SourceLocation{File: "handler.go", Line: 42},
			Rationale: "missing owner check",
			Tentative: model.SeverityHigh,
		},
		{
			ID:        "bola-unverified-2",
			Class:     model.ClassBOLA,
			Endpoint:  model.EndpointRef{ID: "GET /reports"},
			SourceRef: &model.SourceLocation{File: "reports.go", Line: 12},
			Rationale: "not plannable candidate",
			Tentative: model.SeverityMedium,
		},
	}
	savedCands, err := application.candidateRepo.SaveCandidates(ctx, proj.ID, cands, nil)
	if err != nil || !savedCands {
		t.Fatalf("SaveCandidates: saved=%v err=%v", savedCands, err)
	}

	savedPlans, err := application.planRepo.SaveBatchIfInvestigating(ctx, proj.ID, []plan.PlanResult{
		{
			ProjectID:   proj.ID,
			CandidateID: "bola-order-1",
			Approvable:  true,
			BaseURL:     "https://api.example.com",
			Requests: []checks.PlannedRequest{
				{AuthCtx: "userA", Method: "GET", URL: "https://api.example.com/orders/2", Note: "fetch other user order"},
			},
			PlanHash:  "hash-1",
			PlannedAt: time.Now().UTC(),
		},
		{
			ProjectID:           proj.ID,
			CandidateID:         "bola-unverified-2",
			Approvable:          false,
			UnapprovableCode:    plan.ReasonNotPlannable,
			UnapprovableMessage: "missing object ID hints",
			PlannedAt:           time.Now().UTC(),
		},
	})
	if err != nil || !savedPlans {
		t.Fatalf("SaveBatchIfInvestigating: saved=%v err=%v", savedPlans, err)
	}

	// Transition investigating -> awaiting_approval -> verifying -> reporting.
	for _, next := range []project.State{project.StateAwaitingApproval, project.StateVerifying} {
		if _, trErr := application.projects.Transition(ctx, project.TransitionRequest{
			ProjectID: proj.ID,
			To:        next,
			Actor:     "alice",
		}); trErr != nil {
			t.Fatalf("transition to %s: %v", next, trErr)
		}
	}

	runID := uuid.New()
	now := time.Now().UTC()
	if txErr := db.WithTx(ctx, application.pool, func(txCtx context.Context, tx pgx.Tx) error {
		return application.verifyRepo.CreateRunTx(txCtx, tx, verify.Run{
			ID:        runID,
			ProjectID: proj.ID,
			StartedBy: "alice",
			StartedAt: now,
		}, []verify.Item{
			{RunID: runID, CandidateID: "bola-order-1", Ord: 0, Class: model.ClassBOLA, ApprovedPlanHash: "hash-1", Status: verify.ItemStatusPending},
		})
	}); txErr != nil {
		t.Fatalf("CreateRunTx: %v", txErr)
	}

	planIdx := 0
	savedFinding, err := application.verifyRepo.SaveFinding(ctx, verify.FindingRecord{
		ID:                uuid.New(),
		ProjectID:         proj.ID,
		RunID:             runID,
		CandidateID:       "bola-order-1",
		Class:             model.ClassBOLA,
		EndpointID:        "GET /orders/{id}",
		SourceRef:         verify.SourceRef{File: "handler.go", Line: 42},
		TentativeSeverity: model.SeverityHigh,
		Verdict:           checks.VerdictVulnerable,
		Reasoning:         "userA read order 2",
		PlanHash:          "hash-1",
		StartedAt:         now,
		FinishedAt:        now.Add(100 * time.Millisecond),
		Exchanges: []verify.ExchangeRecord{
			{
				Seq:             1,
				PlanIndex:       &planIdx,
				AuthCtx:         "userA",
				Method:          "GET",
				URL:             "https://api.example.com/orders/2",
				RequestHeaders:  http.Header{"Accept": {"application/json"}},
				HasResponse:     true,
				Status:          200,
				ResponseHeaders: http.Header{"Content-Type": {"application/json"}},
				ResponseBody:    []byte(`{"id":2,"secret":"tok-wiring-secret-001"}`),
				StartedAt:       now,
				DurationMS:      15,
			},
		},
	})
	if err != nil || !savedFinding {
		t.Fatalf("SaveFinding: saved=%v err=%v", savedFinding, err)
	}

	if _, trErr := application.projects.Transition(ctx, project.TransitionRequest{
		ProjectID: proj.ID,
		To:        project.StateReporting,
		Actor:     "system",
	}); trErr != nil {
		t.Fatalf("transition reporting: %v", trErr)
	}

	proj, err = application.projects.Get(ctx, proj.ID)
	if err != nil {
		t.Fatalf("Get project: %v", err)
	}

	collector := newReportCollector(application)
	doc, _, err := collector.Collect(ctx, report.CollectParams{
		Project:     proj,
		Generation:  1,
		GeneratedAt: now.Add(time.Second),
		GeneratedBy: "alice",
	})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}

	if doc.Summary.Vulnerable != 1 || len(doc.Findings) != 1 {
		t.Fatalf("findings = %d, summary = %+v", len(doc.Findings), doc.Summary)
	}
	f := doc.Findings[0]
	if f.CandidateID != "bola-order-1" || f.Rationale != "missing owner check" {
		t.Errorf("finding = %+v", f)
	}
	if f.Handler == nil || f.Handler.File != "handler.go" || f.Handler.Line != 40 {
		t.Errorf("handler = %+v, want handler.go:40", f.Handler)
	}
	if len(f.Reproduction) != 1 || f.Reproduction[0].Description != "fetch other user order" {
		t.Errorf("reproduction = %+v", f.Reproduction)
	}
	if doc.Coverage.EndpointsTotal != 2 || doc.Coverage.EndpointsWithHandler != 1 {
		t.Errorf("coverage endpoints = %d/%d", doc.Coverage.EndpointsWithHandler, doc.Coverage.EndpointsTotal)
	}
	if len(doc.Coverage.Warnings) != 1 || doc.Coverage.Warnings[0].Code != "endpoint_without_handler" {
		t.Errorf("coverage warnings = %+v", doc.Coverage.Warnings)
	}
	if len(doc.Coverage.UnverifiedCandidates) != 1 || doc.Coverage.UnverifiedCandidates[0].Reason != report.UnverifiedNotPlannable {
		t.Errorf("unverified = %+v", doc.Coverage.UnverifiedCandidates)
	}
	if len(doc.Placeholders) != 1 || doc.Placeholders[0].Placeholder != "{{auth:userA}}" {
		t.Errorf("placeholders = %+v", doc.Placeholders)
	}
	if doc.Project.VerificationStartedAt == nil || doc.Project.VerificationFinishedAt == nil {
		t.Errorf("verification timestamps missing: start=%v finish=%v", doc.Project.VerificationStartedAt, doc.Project.VerificationFinishedAt)
	}
}

func TestReportRoutesRequireAuth(t *testing.T) {
	_, dbURL := testSuite.NewDB(t)
	token := "report-auth-token-0123456789abcdefghijklmnop"
	opsPath, _ := writeOperatorsFile(t, "alice", token)
	env := map[string]string{
		"WK_HTTP_ADDR":          "127.0.0.1:0",
		"WK_DATABASE_URL":       dbURL,
		"WK_OPERATORS_FILE":     opsPath,
		"WK_KEKS":               "k1:" + makeTestKEKB64(37),
		"WK_ACTIVE_KEK_ID":      "k1",
		"WK_BLOB_DIR":           t.TempDir(),
		"WK_INTAKE_SOURCES_DIR": t.TempDir(),
	}

	application, err := bootApp(t.Context(), lookupFromMap(env), io.Discard, bootOptions{})
	if err != nil {
		t.Fatalf("bootApp: %v", err)
	}
	t.Cleanup(func() {
		_ = application.listener.Close()
		application.shutdownResources()
	})

	if application.reportSvc == nil || application.reportStore == nil {
		t.Fatal("reportSvc and reportStore must be initialized on boot")
	}

	pid := uuid.NewString()
	routes := []struct {
		method string
		path   string
	}{
		{method: http.MethodPost, path: "/api/v1/projects/" + pid + "/report"},
		{method: http.MethodGet, path: "/api/v1/projects/" + pid + "/report/json"},
		{method: http.MethodGet, path: "/api/v1/projects/" + pid + "/report/markdown"},
		{method: http.MethodGet, path: "/api/v1/projects/" + pid + "/report/html"},
	}

	// Unauthenticated POST/GET must return 401.
	for _, rt := range routes {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), rt.method, rt.path, strings.NewReader(""))
		application.echo.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s = %d, want 401", rt.method, rt.path, rec.Code)
		}
	}

	// Authenticated POST/GET for non-existent project must return 404.
	for _, rt := range routes {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), rt.method, rt.path, strings.NewReader(""))
		req.Header.Set("Authorization", "Bearer "+token)
		application.echo.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("auth unknown %s %s = %d %s, want 404", rt.method, rt.path, rec.Code, rec.Body.String())
		}
	}
}
