package plan_test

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

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/plan/plantest"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/server"
	"github.com/sudabon/whiteknight/internal/static"
)

type failingPlanUpserter struct {
	err error
}

func (f failingPlanUpserter) UpsertTx(context.Context, plan.DBTX, plan.PlanResult) error {
	return f.err
}

type stubApprovalInvalidator struct{}

func (stubApprovalInvalidator) ListActiveForReplan(context.Context, plan.DBTX, uuid.UUID) ([]plan.ActiveApproval, error) {
	return nil, nil
}

func (stubApprovalInvalidator) InvalidateForReplan(context.Context, plan.DBTX, uuid.UUID, string, string, time.Time) (bool, error) {
	return true, nil
}

func newPlanTestAuthenticator(t *testing.T, opID string) (*auth.Authenticator, string) {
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

func TestReplanFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	env := newTestEnvelope(t)
	projectSvc := project.NewService(pool)
	authSvc := authctx.NewService(pool, env, projectSvc, nil)
	recorder := audit.NewRecorder(audit.NewStore(env), mask.New(authSvc))
	authSvc.SetAuditor(recorder)
	projectSvc.AddTransitionHook(audit.NewTransitionHook(recorder))

	planRepo := plan.NewRepository(pool)
	chk := plantest.NewSafe()
	reg, err := checks.NewRegistry(chk)
	if err != nil {
		t.Fatal(err)
	}

	planner := plan.NewPlanner(reg, newHostPatternScope(t, "api.example.com"))
	// Inject a failing PlanUpserter into Replanner.
	replanner := plan.NewReplanner(
		authSvc,
		planner,
		failingPlanUpserter{err: errors.New("simulated plan save failure")},
		stubApprovalInvalidator{},
		recorder,
	)
	authSvc.RegisterChangeHook(replanner)

	pid := seedProject(t, pool, projectSvc)
	if _, trErr := projectSvc.Transition(ctx, project.TransitionRequest{
		ProjectID: pid, To: project.StateInvestigating, Actor: "op-1",
	}); trErr != nil {
		t.Fatal(trErr)
	}
	m := &model.CanonicalModel{
		Endpoints: []model.Endpoint{{
			ID: "GET /orders/1", Method: "GET", PathTemplate: "/orders/1",
			Servers: []model.Server{{URL: "https://api.example.com", ResolvedURL: "https://api.example.com", Host: "api.example.com"}},
		}},
	}
	staticRepo := static.NewRepository(pool)
	if _, sErr := staticRepo.SaveResults(ctx, pid, &static.Results{
		Model: m,
		Run:   static.AnalysisRun{ID: uuid.New(), ProjectID: pid, Status: static.RunStatusSucceeded},
	}); sErr != nil {
		t.Fatal(sErr)
	}
	seedCandidate(t, pool, pid, "c-1", "x_safe", "GET /orders/1")

	origReqs := []checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: "https://api.example.com/orders/1", Note: "orig"}}
	origHash, err := plan.Hash(origReqs, nil)
	if err != nil {
		t.Fatal(err)
	}
	if uErr := planRepo.UpsertTx(ctx, nil, plan.PlanResult{
		ProjectID: pid, CandidateID: "c-1", Approvable: true, BaseURL: "https://api.example.com",
		Requests: origReqs, PlanHash: origHash, PlannedAt: time.Now().UTC(),
	}); uErr != nil {
		t.Fatal(uErr)
	}
	// Seed an active approval for c-1.
	if _, execErr := pool.Exec(ctx, `
		INSERT INTO candidate_approvals (
			id, project_id, candidate_id, plan_hash, via, destructive_confirmed, approved_by, approved_at
		) VALUES ($1, $2, 'c-1', $3, 'candidate', false, 'op-1', $4)`,
		uuid.New(), pid, origHash, time.Now().UTC(),
	); execErr != nil {
		t.Fatal(execErr)
	}
	if _, trErr := projectSvc.Transition(ctx, project.TransitionRequest{
		ProjectID: pid, To: project.StateAwaitingApproval, Actor: project.SystemActor,
	}); trErr != nil {
		t.Fatal(trErr)
	}

	authenticator, opToken := newPlanTestAuthenticator(t, "op-1")
	authHandler := authctx.NewHandler(authSvc)
	e := server.New(server.Deps{
		Auth:           authenticator,
		DB:             pool,
		RegisterRoutes: []func(*echo.Group){authHandler.RegisterRoutes},
	})

	// Register "admin" via #9 HTTP API -> must fail because replan fails to save plans.
	postRec := httptest.NewRecorder()
	postReq := httptest.NewRequestWithContext(
		ctx,
		http.MethodPost,
		"/api/v1/projects/"+pid.String()+"/auth-contexts",
		strings.NewReader(`{"name":"admin","kind":"bearer","secret":"admin-secret-1"}`),
	)
	postReq.Header.Set("Authorization", "Bearer "+opToken)
	postReq.Header.Set("Content-Type", "application/json")
	e.ServeHTTP(postRec, postReq)
	if postRec.Code < 500 {
		t.Fatalf("POST auth-contexts status = %d body=%s, want 5xx error", postRec.Code, postRec.Body.String())
	}

	// Verify GET /projects/{id}/auth-contexts does NOT contain "admin".
	getRec := httptest.NewRecorder()
	getReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/projects/"+pid.String()+"/auth-contexts", nil)
	getReq.Header.Set("Authorization", "Bearer "+opToken)
	e.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET auth-contexts status = %d body=%s", getRec.Code, getRec.Body.String())
	}
	var listResp struct {
		AuthContexts []struct {
			Name string `json:"name"`
		} `json:"auth_contexts"`
	}
	if uErr := json.Unmarshal(getRec.Body.Bytes(), &listResp); uErr != nil {
		t.Fatal(uErr)
	}
	for _, ac := range listResp.AuthContexts {
		if ac.Name == "admin" {
			t.Fatalf("admin should have been rolled back, but appeared in GET auth-contexts")
		}
	}

	// Verify c-1 plan hash and active approval are completely unchanged.
	pl, ok, err := planRepo.Get(ctx, nil, pid, "c-1")
	if err != nil || !ok {
		t.Fatalf("planRepo.Get(c-1): ok=%t err=%v", ok, err)
	}
	if pl.PlanHash != origHash {
		t.Fatalf("plan hash changed to %s, want %s", pl.PlanHash, origHash)
	}
	var activeCount int
	if qErr := pool.QueryRow(ctx, `
		SELECT count(*) FROM candidate_approvals
		WHERE project_id = $1 AND candidate_id = 'c-1' AND plan_hash = $2 AND invalidated_at IS NULL`,
		pid, origHash,
	).Scan(&activeCount); qErr != nil {
		t.Fatal(qErr)
	}
	if activeCount != 1 {
		t.Fatalf("active approval count = %d, want 1", activeCount)
	}
}
