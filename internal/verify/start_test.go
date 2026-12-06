package verify_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/jobs"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/server"
	"github.com/sudabon/whiteknight/internal/verify"
)

const testOpToken = "test-operator-token-0123456789abcdef0123456789"

func newTestServer(t *testing.T, pool *pgxpool.Pool, h *verify.Handler) *echo.Echo {
	t.Helper()
	sum := sha256.Sum256([]byte(testOpToken))
	authenticator, err := auth.NewAuthenticator([]config.Operator{{
		ID:          "op-1",
		TokenSHA256: sum,
	}})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	return server.New(server.Deps{
		Auth:           authenticator,
		DB:             pool,
		RegisterRoutes: []func(*echo.Group){h.RegisterRoutes},
	})
}

func seedApprovedCandidate(
	t *testing.T,
	pool *pgxpool.Pool,
	projectID uuid.UUID,
	candID, class, endpointID, baseURL string,
	reqs []checks.PlannedRequest,
	creds []plan.CredBinding,
	destructive bool,
	approved bool,
) string {
	t.Helper()
	ctx := context.Background()
	seedCandidate(t, pool, projectID, candID, class, endpointID)

	planHash, err := plan.Hash(reqs, creds)
	if err != nil {
		t.Fatalf("plan.Hash(%s): %v", candID, err)
	}
	reqsJSON, err := json.Marshal(reqs)
	if err != nil {
		t.Fatalf("marshal reqs: %v", err)
	}
	credsJSON, err := json.Marshal(creds)
	if err != nil {
		t.Fatalf("marshal creds: %v", err)
	}
	now := time.Now().UTC()
	if _, err := pool.Exec(ctx, `
		INSERT INTO candidate_plans (
			project_id, candidate_id, approvable, destructive, base_url,
			requests, credentials, plan_hash, planned_at
		) VALUES ($1, $2, true, $3, $4, $5, $6, $7, $8)`,
		projectID, candID, destructive, baseURL, reqsJSON, credsJSON, planHash, now,
	); err != nil {
		t.Fatalf("insert candidate_plan %s: %v", candID, err)
	}

	if approved {
		if _, err := pool.Exec(ctx, `
			INSERT INTO candidate_approvals (
				id, project_id, candidate_id, plan_hash, via, destructive_confirmed,
				approved_by, approved_at
			) VALUES ($1, $2, $3, $4, 'candidate', $5, 'op-1', $6)`,
			uuid.New(), projectID, candID, planHash, destructive, now,
		); err != nil {
			t.Fatalf("insert candidate_approval %s: %v", candID, err)
		}
	}
	return planHash
}

func transitionState(t *testing.T, svc *project.Service, projectID uuid.UUID, states ...project.State) {
	t.Helper()
	for _, st := range states {
		if _, err := svc.Transition(context.Background(), project.TransitionRequest{
			ProjectID: projectID,
			To:        st,
			Actor:     "op-1",
		}); err != nil {
			t.Fatalf("transition to %s: %v", st, err)
		}
	}
}

func TestStartVerify(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	env := newTestEnvelope(t)
	auditStore := audit.NewStore(env)
	masker := mask.New(nil)
	recorder := audit.NewRecorder(auditStore, masker)
	projectSvc := project.NewService(pool, project.WithTransitionHooks(audit.NewTransitionHook(recorder)))
	runner := jobs.NewRunner(pool, projectSvc)
	repo := verify.NewRepository(pool, env, masker)
	handler := verify.NewHandler(pool, projectSvc, runner, repo)
	e := newTestServer(t, pool, handler)

	doVerify := func(projectID, token, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/projects/"+projectID+"/verify", strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		e.ServeHTTP(rec, req)
		return rec
	}

	t.Run("success_202_with_audit_actor_and_ignores_body", func(t *testing.T) {
		pid := seedProject(t, pool, projectSvc)
		transitionState(t, projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
		seedApprovedCandidate(t, pool, pid, "c-2", "bola", "GET /orders/2", "https://api.example.com",
			[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: "https://api.example.com/orders/2"}}, nil, false, true)
		seedApprovedCandidate(t, pool, pid, "c-1", "bola", "GET /orders/1", "https://api.example.com",
			[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: "https://api.example.com/orders/1"}}, nil, false, true)

		// Send arbitrary invalid-JSON body; must be ignored.
		rec := doVerify(pid.String(), testOpToken, "not-even-json {{{")
		if rec.Code != http.StatusAccepted {
			t.Fatalf("status = %d body=%s, want 202", rec.Code, rec.Body.String())
		}
		var resp struct {
			ProjectID      string `json:"project_id"`
			State          string `json:"state"`
			RunID          string `json:"run_id"`
			CandidateCount int    `json:"candidate_count"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal response: %v", err)
		}
		if resp.ProjectID != pid.String() || resp.State != "verifying" || resp.CandidateCount != 2 || resp.RunID == "" {
			t.Fatalf("unexpected response: %+v", resp)
		}

		// Verify audit state_transition with actor op-1 (awaiting_approval -> verifying).
		events, err := auditStore.List(ctx, pool, audit.ListFilter{
			ProjectID: pid,
			Types:     []audit.EventType{audit.TypeStateTransition},
		})
		if err != nil {
			t.Fatalf("audit list: %v", err)
		}
		found := false
		for _, ev := range events {
			var sum map[string]any
			_ = json.Unmarshal(ev.Summary, &sum)
			if sum["from"] == "awaiting_approval" && sum["to"] == "verifying" && ev.Actor.Kind == audit.ActorOperator && ev.Actor.ID == "op-1" {
				found = true
			}
		}
		if !found {
			t.Fatal("expected state_transition audit event (awaiting_approval -> verifying) with actor op-1")
		}

		// Verify snapshot items are ordered by candidate_id ASC (c-1 then c-2).
		runUUID, err := uuid.Parse(resp.RunID)
		if err != nil {
			t.Fatalf("parse run_id: %v", err)
		}
		_, items, err := repo.GetRunByID(ctx, runUUID)
		if err != nil || len(items) != 2 || items[0].CandidateID != "c-1" || items[1].CandidateID != "c-2" {
			t.Fatalf("unexpected snapshot items: %+v err=%v", items, err)
		}
	})

	t.Run("no_approved_candidates_409", func(t *testing.T) {
		pid := seedProject(t, pool, projectSvc)
		transitionState(t, projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
		seedApprovedCandidate(t, pool, pid, "c-1", "bola", "GET /orders/1", "https://api.example.com",
			[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: "https://api.example.com/orders/1"}}, nil, false, false)

		rec := doVerify(pid.String(), testOpToken, "")
		if rec.Code != http.StatusConflict {
			t.Fatalf("status = %d body=%s, want 409", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), verify.CodeNoApprovedCandidates) {
			t.Fatalf("expected code %s, got %s", verify.CodeNoApprovedCandidates, rec.Body.String())
		}
		proj, _ := projectSvc.Get(ctx, pid)
		if proj.State != project.StateAwaitingApproval {
			t.Fatalf("project state = %s, want awaiting_approval", proj.State)
		}
		var jobCount int
		_ = pool.QueryRow(ctx, `SELECT COUNT(*) FROM jobs WHERE project_id = $1`, pid).Scan(&jobCount)
		if jobCount != 0 {
			t.Fatalf("job count = %d, want 0", jobCount)
		}
	})

	t.Run("invalid_state_all_five_states", func(t *testing.T) {
		statePaths := []struct {
			name   string
			target project.State
			steps  []project.State
		}{
			{name: "created", target: project.StateCreated},
			{name: "investigating", target: project.StateInvestigating, steps: []project.State{project.StateInvestigating}},
			{name: "verifying", target: project.StateVerifying, steps: []project.State{project.StateInvestigating, project.StateAwaitingApproval, project.StateVerifying}},
			{name: "reporting", target: project.StateReporting, steps: []project.State{project.StateInvestigating, project.StateAwaitingApproval, project.StateVerifying, project.StateReporting}},
			{name: "done", target: project.StateDone, steps: []project.State{project.StateInvestigating, project.StateAwaitingApproval, project.StateVerifying, project.StateReporting, project.StateDone}},
		}
		for _, tc := range statePaths {
			t.Run(tc.name, func(t *testing.T) {
				pid := seedProject(t, pool, projectSvc)
				transitionState(t, projectSvc, pid, tc.steps...)
				rec := doVerify(pid.String(), testOpToken, "")
				if rec.Code != http.StatusConflict {
					t.Fatalf("status = %d body=%s, want 409", rec.Code, rec.Body.String())
				}
				if !strings.Contains(rec.Body.String(), `"invalid_state"`) || !strings.Contains(rec.Body.String(), string(tc.target)) {
					t.Fatalf("expected invalid_state mentioning %q, got %s", tc.target, rec.Body.String())
				}
				proj, _ := projectSvc.Get(ctx, pid)
				if proj.State != tc.target {
					t.Fatalf("project state changed to %s, want %s", proj.State, tc.target)
				}
			})
		}
	})

	t.Run("plan_integrity_mismatch_409", func(t *testing.T) {
		pid := seedProject(t, pool, projectSvc)
		transitionState(t, projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
		seedApprovedCandidate(t, pool, pid, "c-1", "bola", "GET /orders/1", "https://api.example.com",
			[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: "https://api.example.com/orders/1"}}, nil, false, true)

		// Directly tamper stored plan requests in DB.
		if _, err := pool.Exec(ctx, `
			UPDATE candidate_plans
			SET requests = '[{"auth_ctx":"anonymous","method":"GET","url":"https://api.example.com/orders/999"}]'::jsonb
			WHERE project_id = $1 AND candidate_id = 'c-1'`, pid); err != nil {
			t.Fatalf("tamper plan: %v", err)
		}

		rec := doVerify(pid.String(), testOpToken, "")
		if rec.Code != http.StatusConflict {
			t.Fatalf("status = %d body=%s, want 409", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), verify.CodePlanIntegrityMismatch) {
			t.Fatalf("expected code %s, got %s", verify.CodePlanIntegrityMismatch, rec.Body.String())
		}
		proj, _ := projectSvc.Get(ctx, pid)
		if proj.State != project.StateAwaitingApproval {
			t.Fatalf("project state = %s, want awaiting_approval", proj.State)
		}
		var jobCount int
		_ = pool.QueryRow(ctx, `SELECT COUNT(*) FROM jobs WHERE project_id = $1`, pid).Scan(&jobCount)
		if jobCount != 0 {
			t.Fatalf("job count = %d, want 0", jobCount)
		}
	})

	t.Run("concurrent_starts_only_one_succeeds", func(t *testing.T) {
		pid := seedProject(t, pool, projectSvc)
		transitionState(t, projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
		seedApprovedCandidate(t, pool, pid, "c-1", "bola", "GET /orders/1", "https://api.example.com",
			[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: "https://api.example.com/orders/1"}}, nil, false, true)

		var (
			wg    sync.WaitGroup
			mu    sync.Mutex
			codes []int
			start = make(chan struct{})
		)
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				rec := doVerify(pid.String(), testOpToken, "")
				mu.Lock()
				codes = append(codes, rec.Code)
				mu.Unlock()
			}()
		}
		close(start)
		wg.Wait()

		accepted, conflict := 0, 0
		for _, c := range codes {
			switch c {
			case http.StatusAccepted:
				accepted++
			case http.StatusConflict:
				conflict++
			}
		}
		if accepted != 1 || conflict != 1 {
			t.Fatalf("concurrent codes = %v, want one 202 and one 409", codes)
		}
		var jobCount int
		_ = pool.QueryRow(ctx, `SELECT COUNT(*) FROM jobs WHERE project_id = $1`, pid).Scan(&jobCount)
		if jobCount != 1 {
			t.Fatalf("job count = %d, want 1", jobCount)
		}
	})

	t.Run("not_found_404_and_unauthorized_401", func(t *testing.T) {
		rec401 := doVerify(uuid.NewString(), "", "")
		if rec401.Code != http.StatusUnauthorized {
			t.Fatalf("unauth status = %d, want 401", rec401.Code)
		}
		rec404 := doVerify(uuid.NewString(), testOpToken, "")
		if rec404.Code != http.StatusNotFound {
			t.Fatalf("missing project status = %d, want 404", rec404.Code)
		}
		if !strings.Contains(rec404.Body.String(), `"not_found"`) {
			t.Fatalf("expected not_found error, got %s", rec404.Body.String())
		}
	})
}
