package approval_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/approval"
	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/intake"
	"github.com/sudabon/whiteknight/internal/investigation"
	"github.com/sudabon/whiteknight/internal/jobs"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/normalize"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/plan/plantest"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/server"
	"github.com/sudabon/whiteknight/internal/static"
)

type passiveSources struct {
	dir     string
	openAPI []byte
}

func (s passiveSources) Get(_ context.Context, projectID string) (intake.Source, error) {
	return intake.Source{ProjectID: projectID, Dir: s.dir}, nil
}

func (s passiveSources) OpenOpenAPI(_ context.Context, _ string) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader(string(s.openAPI))), nil
}

func (s passiveSources) OpenSourceZip(_ context.Context, _ string) (io.ReadCloser, error) {
	return nil, errors.New("unused")
}

type passiveAnalyzer struct{}

func (passiveAnalyzer) Analyze(_ context.Context, projectID uuid.UUID, _ string, base *model.CanonicalModel) (*static.Results, error) {
	return &static.Results{
		Model: base,
		Run:   static.AnalysisRun{ID: uuid.New(), ProjectID: projectID, Status: static.RunStatusSucceeded},
	}, nil
}

// fakeHTTPAuthLLM implements normalize.AuthLLM and posts to a fake LLM httptest.Server during normalization.
type fakeHTTPAuthLLM struct {
	endpoint string
}

func (fakeHTTPAuthLLM) Available() bool { return true }

func (fakeHTTPAuthLLM) FailureKind(error) string { return "" }

func (f fakeHTTPAuthLLM) Complete(ctx context.Context, _, _, _ string, _ []normalize.LLMMessage, _ int) (string, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, f.endpoint, strings.NewReader(`{}`))
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		return "", err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	return `{"results":[{"endpoint_id":"GET /orders/{id}","requires_auth":"required","schemes":[],"roles":[],"rationale":"fake llm guess"}]}`, nil
}

type observingPostStep struct {
	inner      investigation.PostStep
	llmHits    *atomic.Int64
	hitsBefore atomic.Int64
	hitsAfter  atomic.Int64
}

func (s *observingPostStep) Name() string { return s.inner.Name() }

func (s *observingPostStep) Run(ctx context.Context, in investigation.PostStepInput) error {
	s.hitsBefore.Store(s.llmHits.Load())
	err := s.inner.Run(ctx, in)
	s.hitsAfter.Store(s.llmHits.Load())
	return err
}

func TestNoActiveSendDuringPlanningAndApproval(t *testing.T) {
	ctx := context.Background()

	// Observing target server: must receive 0 requests throughout investigation, listing, approval, and replanning.
	var targetHits atomic.Int64
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	targetURL, err := url.Parse(targetSrv.URL)
	if err != nil {
		t.Fatal(err)
	}

	// Fake LLM server: must receive 0 requests during verification_planning, listing, approval, and replanning.
	var llmHits atomic.Int64
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		llmHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer llmSrv.Close()

	openAPIDoc := []byte(`openapi: 3.0.3
info:
  title: Passive Test API
  version: "1.0.0"
servers:
  - url: ` + targetSrv.URL + `
paths:
  /orders/{id}:
    get:
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
      responses:
        "200":
          description: ok
`)

	srcDir := t.TempDir()
	if mkErr := os.MkdirAll(filepath.Join(srcDir, "src"), 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}
	if wErr := os.WriteFile(filepath.Join(srcDir, "src", "app.go"), []byte("package app\n"), 0o600); wErr != nil {
		t.Fatal(wErr)
	}

	runFlow := func(t *testing.T, withLLM bool) {
		t.Helper()
		pool := newPool(t)
		env := newTestEnvelope(t)
		projectSvc := project.NewService(pool)
		authSvc := authctx.NewService(pool, env, projectSvc, nil)
		auditStore := audit.NewStore(env)
		recorder := audit.NewRecorder(auditStore, mask.New(authSvc))
		authSvc.SetAuditor(recorder)
		projectSvc.AddTransitionHook(audit.NewTransitionHook(recorder))

		safeChk := plantest.NewSafe()
		reg, rErr := checks.NewRegistry(safeChk)
		if rErr != nil {
			t.Fatal(rErr)
		}

		planRepo := plan.NewRepository(pool)
		appRepo := approval.NewRepository(pool)
		scope := newAllowAllTestScope(targetURL.Hostname())
		planner := plan.NewPlanner(reg, scope)
		innerStep := plan.NewPlanningStep(projectSvc, authSvc, planner, planRepo)
		obsStep := &observingPostStep{inner: innerStep, llmHits: &llmHits}
		replanner := plan.NewReplanner(authSvc, planner, planRepo, appRepo, recorder)
		authSvc.RegisterChangeHook(replanner)

		norm := &normalize.Normalizer{}
		if withLLM {
			norm.LLM = fakeHTTPAuthLLM{endpoint: llmSrv.URL}
		}

		pipeline := investigation.NewPipeline(investigation.Deps{
			Projects:      projectSvc,
			Sources:       passiveSources{dir: srcDir, openAPI: openAPIDoc},
			Normalizer:    norm,
			Analyzer:      passiveAnalyzer{},
			StaticRepo:    static.NewRepository(pool),
			CandidateRepo: investigation.NewCandidateRepository(pool),
			Registry:      reg,
		})
		if regErr := pipeline.RegisterPostStep(obsStep); regErr != nil {
			t.Fatal(regErr)
		}

		runner := jobs.NewRunner(pool, projectSvc)
		runner.Register(investigation.JobKindInvestigate, pipeline.HandleJob)
		runner.Start(ctx)
		t.Cleanup(func() { _ = runner.Shutdown(5 * time.Second) })

		pid := seedProject(t, pool, projectSvc, project.Metadata{
			Name:                  "passive-plan-test",
			StartURL:              targetSrv.URL,
			AllowedAPIDomains:     []string{targetURL.Hostname()},
			AllowedInternalCIDRs:  []string{"127.0.0.0/8"},
			RateLimitRPS:          5,
			MaxConcurrency:        2,
			RequestTimeoutSeconds: 15,
		})

		// 1. Run investigation (including verification_planning).
		if txErr := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
			if _, trErr := projectSvc.TransitionTx(txCtx, tx, project.TransitionRequest{
				ProjectID: pid,
				From:      []project.State{project.StateCreated},
				To:        project.StateInvestigating,
				Actor:     "op-1",
			}); trErr != nil {
				return trErr
			}
			_, enqErr := runner.Enqueue(txCtx, tx, pid, investigation.JobKindInvestigate, nil)
			return enqErr
		}); txErr != nil {
			t.Fatalf("enqueue investigation: %v", txErr)
		}

		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			p, gErr := projectSvc.Get(ctx, pid)
			if gErr != nil {
				t.Fatal(gErr)
			}
			if p.State == project.StateAwaitingApproval {
				break
			}
			if p.State == project.StateFailed {
				t.Fatalf("project failed: %+v", p.Failure)
			}
			time.Sleep(20 * time.Millisecond)
		}
		p, err := projectSvc.Get(ctx, pid)
		if err != nil || p.State != project.StateAwaitingApproval {
			t.Fatalf("state = %q (err=%v), want awaiting_approval", p.State, err)
		}

		// Verify planning step itself called LLM 0 times.
		if obsStep.hitsAfter.Load() != obsStep.hitsBefore.Load() {
			t.Fatalf("LLM was called %d times during verification_planning, want 0",
				obsStep.hitsAfter.Load()-obsStep.hitsBefore.Load())
		}

		llmAfterPlan := llmHits.Load()

		// 2. GET /projects/{id}/candidates, POST /projects/{id}/approvals, POST /projects/{id}/auth-contexts (admin replan).
		authenticator, opToken := newTestAuthenticator(t, "op-1")
		vb := approval.NewViewBuilder(pool, planRepo, appRepo, authSvc, mask.New(authSvc), reg)
		appSvc := approval.NewService(pool, projectSvc, planRepo, appRepo, recorder, reg)
		appHandler := approval.NewHandler(vb, appSvc)
		authHandler := authctx.NewHandler(authSvc)
		e := server.New(server.Deps{
			Auth: authenticator, DB: pool,
			RegisterRoutes: []func(*echo.Group){appHandler.RegisterRoutes, authHandler.RegisterRoutes},
		})

		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/projects/"+pid.String()+"/candidates", nil)
		req.Header.Set("Authorization", "Bearer "+opToken)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET candidates = %d %s", rec.Code, rec.Body.String())
		}
		var candResp approval.CandidatesResponse
		if uErr := json.Unmarshal(rec.Body.Bytes(), &candResp); uErr != nil {
			t.Fatal(uErr)
		}
		if len(candResp.Candidates) != 1 || !candResp.Candidates[0].Approvable {
			t.Fatalf("expected 1 approvable candidate, got %+v", candResp.Candidates)
		}
		candID := candResp.Candidates[0].ID

		req = httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/projects/"+pid.String()+"/approvals",
			strings.NewReader(`{"candidates":[{"id":"`+candID+`"}]}`))
		req.Header.Set("Authorization", "Bearer "+opToken)
		req.Header.Set("Content-Type", "application/json")
		rec = httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST approvals = %d %s", rec.Code, rec.Body.String())
		}

		req = httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/projects/"+pid.String()+"/auth-contexts",
			strings.NewReader(`{"name":"admin","kind":"bearer","secret":"secret-token-admin-passive"}`))
		req.Header.Set("Authorization", "Bearer "+opToken)
		req.Header.Set("Content-Type", "application/json")
		rec = httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST auth-contexts (admin) = %d %s", rec.Code, rec.Body.String())
		}

		// Verify 0 LLM calls during listing, approval, and replanning.
		if llmHits.Load() != llmAfterPlan {
			t.Fatalf("LLM was called %d times during candidates/approval/replan, want 0", llmHits.Load()-llmAfterPlan)
		}

		// Verify 0 active HTTP requests sent to target server.
		if targetHits.Load() != 0 {
			t.Fatalf("target observation server received %d requests, want 0", targetHits.Load())
		}

		// Verify 0 http_exchange audit events.
		exchanges, aErr := auditStore.List(ctx, pool, audit.ListFilter{
			ProjectID: pid,
			Types:     []audit.EventType{audit.TypeHTTPExchange},
		})
		if aErr != nil {
			t.Fatal(aErr)
		}
		if len(exchanges) != 0 {
			t.Fatalf("http_exchange audit events = %d, want 0", len(exchanges))
		}
	}

	t.Run("with_fake_llm_configured", func(t *testing.T) {
		targetHits.Store(0)
		llmHits.Store(0)
		runFlow(t, true)
	})

	t.Run("with_llm_disabled", func(t *testing.T) {
		targetHits.Store(0)
		llmHits.Store(0)
		runFlow(t, false)
		if llmHits.Load() != 0 {
			t.Fatalf("expected 0 LLM hits when LLM disabled, got %d", llmHits.Load())
		}
	})
}
