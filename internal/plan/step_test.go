package plan_test

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/crypto"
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
	"github.com/sudabon/whiteknight/internal/static"
)

const testOpenAPI = `openapi: 3.0.3
info:
  title: Test API
  version: "1.0.0"
servers:
  - url: https://api.example.com/v1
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
    delete:
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
      responses:
        "204":
          description: deleted
`

type stubSources struct {
	dir     string
	openAPI []byte
}

func (s stubSources) Get(_ context.Context, projectID string) (intake.Source, error) {
	return intake.Source{ProjectID: projectID, Dir: s.dir}, nil
}

func (s stubSources) OpenOpenAPI(_ context.Context, _ string) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader(string(s.openAPI))), nil
}

func (s stubSources) OpenSourceZip(_ context.Context, _ string) (io.ReadCloser, error) {
	return nil, errors.New("unused")
}

type noopAnalyzer struct{}

func (noopAnalyzer) Analyze(_ context.Context, projectID uuid.UUID, _ string, base *model.CanonicalModel) (*static.Results, error) {
	return &static.Results{
		Model: base,
		Run: static.AnalysisRun{
			ID:        uuid.New(),
			ProjectID: projectID,
			Status:    static.RunStatusSucceeded,
		},
	}, nil
}

type failingBatchStore struct {
	err error
}

func (f failingBatchStore) SaveBatchIfInvestigating(context.Context, uuid.UUID, []plan.PlanResult) (bool, error) {
	return false, f.err
}

func newTestEnvelope(t *testing.T) *crypto.Envelope {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	prov, err := crypto.NewStaticKeyProvider(map[string][]byte{"k1": key}, "k1")
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	return crypto.NewEnvelope(prov)
}

func makeSourceDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	srcFile := filepath.Join(dir, "src", "app.go")
	if err := os.MkdirAll(filepath.Dir(srcFile), 0o750); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}
	if err := os.WriteFile(srcFile, []byte("package app\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	return dir
}

func TestPlanningStep(t *testing.T) {
	ctx := context.Background()

	enqueueInvestigate := func(
		t *testing.T,
		pool *pgxpool.Pool,
		projectSvc *project.Service,
		runner *jobs.Runner,
		projectID uuid.UUID,
	) {
		t.Helper()
		err := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
			if _, trErr := projectSvc.TransitionTx(txCtx, tx, project.TransitionRequest{
				ProjectID: projectID,
				From:      []project.State{project.StateCreated},
				To:        project.StateInvestigating,
				Actor:     "op-1",
			}); trErr != nil {
				return trErr
			}
			_, enqErr := runner.Enqueue(txCtx, tx, projectID, investigation.JobKindInvestigate, nil)
			return enqErr
		})
		if err != nil {
			t.Fatalf("transition + enqueue investigate job: %v", err)
		}
	}

	runPipelineJob := func(
		t *testing.T,
		pool *pgxpool.Pool,
		projectSvc *project.Service,
		runner *jobs.Runner,
		projectID uuid.UUID,
	) *project.Project {
		t.Helper()
		enqueueInvestigate(t, pool, projectSvc, runner, projectID)
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			p, err := projectSvc.Get(ctx, projectID)
			if err != nil {
				t.Fatalf("get project: %v", err)
			}
			if p.State != project.StateInvestigating && p.State != project.StateCreated {
				return p
			}
			time.Sleep(20 * time.Millisecond)
		}
		p, _ := projectSvc.Get(ctx, projectID)
		t.Fatalf("timed out waiting for job completion; state=%v", p.State)
		return nil
	}

	t.Run("plans_two_candidates_and_excludes_secret_from_env", func(t *testing.T) {
		pool := newPool(t)
		env := newTestEnvelope(t)
		projectSvc := project.NewService(pool)
		authSvc := authctx.NewService(pool, env, projectSvc, nil)
		recorder := audit.NewRecorder(audit.NewStore(env), mask.New(authSvc))
		authSvc.SetAuditor(recorder)
		projectSvc.AddTransitionHook(audit.NewTransitionHook(recorder))

		projectID := seedProject(t, pool, projectSvc)
		const secret = "secret-token-A"
		if _, err := authSvc.Register(ctx, projectID, "op-1", authctx.RegisterInput{
			Name:           "userA",
			Kind:           authctx.KindBearer,
			Secret:         authctx.NewSecretString(secret),
			KnownObjectIDs: map[string][]string{"order": {"ord-1"}},
		}); err != nil {
			t.Fatalf("register userA: %v", err)
		}

		safeChk := plantest.NewSafe()
		reg, err := checks.NewRegistry(safeChk)
		if err != nil {
			t.Fatal(err)
		}

		planRepo := plan.NewRepository(pool)
		planner := plan.NewPlanner(reg, newHostPatternScope(t, "api.example.com"))
		step := plan.NewPlanningStep(projectSvc, authSvc, planner, planRepo)

		pipeline := investigation.NewPipeline(investigation.Deps{
			Projects:      projectSvc,
			Sources:       stubSources{dir: makeSourceDir(t), openAPI: []byte(testOpenAPI)},
			Normalizer:    &normalize.Normalizer{},
			Analyzer:      noopAnalyzer{},
			StaticRepo:    static.NewRepository(pool),
			CandidateRepo: investigation.NewCandidateRepository(pool),
			Registry:      reg,
		})
		if regErr := pipeline.RegisterPostStep(step); regErr != nil {
			t.Fatalf("RegisterPostStep: %v", regErr)
		}

		runner := jobs.NewRunner(pool, projectSvc)
		runner.Register(investigation.JobKindInvestigate, pipeline.HandleJob)
		runner.Start(ctx)
		t.Cleanup(func() { _ = runner.Shutdown(5 * time.Second) })

		p := runPipelineJob(t, pool, projectSvc, runner, projectID)
		if p.State != project.StateAwaitingApproval {
			t.Fatalf("state = %q, want awaiting_approval (failure=%+v)", p.State, p.Failure)
		}

		plans, err := planRepo.ListByProject(ctx, nil, projectID)
		if err != nil {
			t.Fatalf("ListByProject: %v", err)
		}
		if len(plans) != 2 {
			t.Fatalf("len(plans) = %d, want 2", len(plans))
		}
		for _, pl := range plans {
			if !pl.Approvable || pl.PlanHash == "" || pl.BaseURL != "https://api.example.com/v1" || len(pl.Requests) == 0 {
				t.Errorf("unexpected plan: %+v", pl)
			}
			if pl.Destructive {
				t.Errorf("x_safe plan should not be destructive")
			}
		}

		recorded := safeChk.RecordedEnvs()
		if len(recorded) != 2 {
			t.Fatalf("len(recordedEnvs) = %d, want 2", len(recorded))
		}
		for _, re := range recorded {
			assertNoStringInValue(t, reflect.ValueOf(re), secret, make(map[uintptr]bool))
		}
	})

	t.Run("zero_candidates_succeeds", func(t *testing.T) {
		pool := newPool(t)
		env := newTestEnvelope(t)
		projectSvc := project.NewService(pool)
		authSvc := authctx.NewService(pool, env, projectSvc, nil)
		recorder := audit.NewRecorder(audit.NewStore(env), mask.New(authSvc))
		authSvc.SetAuditor(recorder)

		projectID := seedProject(t, pool, projectSvc)
		reg, err := checks.NewRegistry()
		if err != nil {
			t.Fatal(err)
		}

		planRepo := plan.NewRepository(pool)
		planner := plan.NewPlanner(reg, newHostPatternScope(t, "api.example.com"))
		step := plan.NewPlanningStep(projectSvc, authSvc, planner, planRepo)

		pipeline := investigation.NewPipeline(investigation.Deps{
			Projects:      projectSvc,
			Sources:       stubSources{dir: makeSourceDir(t), openAPI: []byte(testOpenAPI)},
			Normalizer:    &normalize.Normalizer{},
			Analyzer:      noopAnalyzer{},
			StaticRepo:    static.NewRepository(pool),
			CandidateRepo: investigation.NewCandidateRepository(pool),
			Registry:      reg,
		})
		if regErr := pipeline.RegisterPostStep(step); regErr != nil {
			t.Fatal(regErr)
		}

		runner := jobs.NewRunner(pool, projectSvc)
		runner.Register(investigation.JobKindInvestigate, pipeline.HandleJob)
		runner.Start(ctx)
		t.Cleanup(func() { _ = runner.Shutdown(5 * time.Second) })

		p := runPipelineJob(t, pool, projectSvc, runner, projectID)
		if p.State != project.StateAwaitingApproval {
			t.Fatalf("state = %q, want awaiting_approval (failure=%+v)", p.State, p.Failure)
		}
	})

	t.Run("db_error_on_save_fails_project_with_post_step_failed", func(t *testing.T) {
		pool := newPool(t)
		env := newTestEnvelope(t)
		projectSvc := project.NewService(pool)
		authSvc := authctx.NewService(pool, env, projectSvc, nil)
		recorder := audit.NewRecorder(audit.NewStore(env), mask.New(authSvc))
		authSvc.SetAuditor(recorder)

		projectID := seedProject(t, pool, projectSvc)
		safeChk := plantest.NewSafe()
		reg, err := checks.NewRegistry(safeChk)
		if err != nil {
			t.Fatal(err)
		}

		planner := plan.NewPlanner(reg, newHostPatternScope(t, "api.example.com"))
		step := plan.NewPlanningStep(projectSvc, authSvc, planner, failingBatchStore{err: errors.New("simulated db write error")})

		pipeline := investigation.NewPipeline(investigation.Deps{
			Projects:      projectSvc,
			Sources:       stubSources{dir: makeSourceDir(t), openAPI: []byte(testOpenAPI)},
			Normalizer:    &normalize.Normalizer{},
			Analyzer:      noopAnalyzer{},
			StaticRepo:    static.NewRepository(pool),
			CandidateRepo: investigation.NewCandidateRepository(pool),
			Registry:      reg,
		})
		if regErr := pipeline.RegisterPostStep(step); regErr != nil {
			t.Fatal(regErr)
		}

		runner := jobs.NewRunner(pool, projectSvc)
		runner.Register(investigation.JobKindInvestigate, pipeline.HandleJob)
		runner.Start(ctx)
		t.Cleanup(func() { _ = runner.Shutdown(5 * time.Second) })

		p := runPipelineJob(t, pool, projectSvc, runner, projectID)
		if p.State != project.StateFailed {
			t.Fatalf("state = %q, want failed", p.State)
		}
		if p.Failure == nil || p.Failure.Code != investigation.CodePostStepFailed {
			t.Fatalf("failure = %+v, want code=%q", p.Failure, investigation.CodePostStepFailed)
		}
		if !strings.Contains(p.Failure.Message, plan.PostStepName) {
			t.Fatalf("failure message = %q, want to contain %q", p.Failure.Message, plan.PostStepName)
		}
	})

	t.Run("cancel_during_planning_saves_nothing_and_stays_cancelled", func(t *testing.T) {
		pool := newPool(t)
		env := newTestEnvelope(t)
		projectSvc := project.NewService(pool)
		authSvc := authctx.NewService(pool, env, projectSvc, nil)
		recorder := audit.NewRecorder(audit.NewStore(env), mask.New(authSvc))
		authSvc.SetAuditor(recorder)

		projectID := seedProject(t, pool, projectSvc)

		started := make(chan struct{}, 1)
		release := make(chan struct{})
		safeChk := plantest.NewSafe(plantest.Config{
			PlanFn: func(pCtx context.Context, _ checks.Candidate, _ *checks.TargetEnv) ([]checks.PlannedRequest, error) {
				select {
				case started <- struct{}{}:
				default:
				}
				select {
				case <-pCtx.Done():
					return nil, pCtx.Err()
				case <-release:
					return nil, errors.New("released")
				}
			},
		})
		reg, err := checks.NewRegistry(safeChk)
		if err != nil {
			t.Fatal(err)
		}

		planRepo := plan.NewRepository(pool)
		planner := plan.NewPlanner(reg, newHostPatternScope(t, "api.example.com"))
		step := plan.NewPlanningStep(projectSvc, authSvc, planner, planRepo)

		pipeline := investigation.NewPipeline(investigation.Deps{
			Projects:      projectSvc,
			Sources:       stubSources{dir: makeSourceDir(t), openAPI: []byte(testOpenAPI)},
			Normalizer:    &normalize.Normalizer{},
			Analyzer:      noopAnalyzer{},
			StaticRepo:    static.NewRepository(pool),
			CandidateRepo: investigation.NewCandidateRepository(pool),
			Registry:      reg,
		})
		if regErr := pipeline.RegisterPostStep(step); regErr != nil {
			t.Fatal(regErr)
		}

		runner := jobs.NewRunner(pool, projectSvc)
		projectSvc.SetJobCanceller(runner)
		runner.Register(investigation.JobKindInvestigate, pipeline.HandleJob)
		runner.Start(ctx)
		t.Cleanup(func() {
			close(release)
			_ = runner.Shutdown(5 * time.Second)
		})

		enqueueInvestigate(t, pool, projectSvc, runner, projectID)

		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for planning step to start")
		}

		if _, cancelErr := projectSvc.Cancel(ctx, projectID, "op-1"); cancelErr != nil {
			t.Fatalf("cancel project: %v", cancelErr)
		}

		// Wait briefly for job worker to unwind.
		time.Sleep(150 * time.Millisecond)

		p, err := projectSvc.Get(ctx, projectID)
		if err != nil {
			t.Fatal(err)
		}
		if p.State != project.StateCancelled {
			t.Fatalf("state = %q, want cancelled", p.State)
		}
		plans, err := planRepo.ListByProject(ctx, nil, projectID)
		if err != nil {
			t.Fatal(err)
		}
		if len(plans) != 0 {
			t.Fatalf("expected 0 saved plans after cancel, got %d", len(plans))
		}
	})

	t.Run("one_candidate_panic_does_not_block_other_candidates", func(t *testing.T) {
		pool := newPool(t)
		env := newTestEnvelope(t)
		projectSvc := project.NewService(pool)
		authSvc := authctx.NewService(pool, env, projectSvc, nil)
		recorder := audit.NewRecorder(audit.NewStore(env), mask.New(authSvc))
		authSvc.SetAuditor(recorder)

		projectID := seedProject(t, pool, projectSvc)
		safeChk := plantest.NewSafe()
		destrChk := plantest.NewDestructive(plantest.Config{
			Mode:         plantest.ModePanic,
			PanicMessage: "destructive panic",
		})
		reg, err := checks.NewRegistry(safeChk, destrChk)
		if err != nil {
			t.Fatal(err)
		}

		planRepo := plan.NewRepository(pool)
		planner := plan.NewPlanner(reg, newHostPatternScope(t, "api.example.com"))
		step := plan.NewPlanningStep(projectSvc, authSvc, planner, planRepo)

		pipeline := investigation.NewPipeline(investigation.Deps{
			Projects:      projectSvc,
			Sources:       stubSources{dir: makeSourceDir(t), openAPI: []byte(testOpenAPI)},
			Normalizer:    &normalize.Normalizer{},
			Analyzer:      noopAnalyzer{},
			StaticRepo:    static.NewRepository(pool),
			CandidateRepo: investigation.NewCandidateRepository(pool),
			Registry:      reg,
		})
		if regErr := pipeline.RegisterPostStep(step); regErr != nil {
			t.Fatal(regErr)
		}

		runner := jobs.NewRunner(pool, projectSvc)
		runner.Register(investigation.JobKindInvestigate, pipeline.HandleJob)
		runner.Start(ctx)
		t.Cleanup(func() { _ = runner.Shutdown(5 * time.Second) })

		p := runPipelineJob(t, pool, projectSvc, runner, projectID)
		if p.State != project.StateAwaitingApproval {
			t.Fatalf("state = %q, want awaiting_approval (failure=%+v)", p.State, p.Failure)
		}

		plans, err := planRepo.ListByProject(ctx, nil, projectID)
		if err != nil {
			t.Fatal(err)
		}
		approvableCount := 0
		rejectedDestructiveCount := 0
		for _, pl := range plans {
			if pl.Approvable && !pl.Destructive {
				approvableCount++
			}
			if !pl.Approvable && pl.Destructive && pl.UnapprovableCode == plan.ReasonPlanRejected {
				rejectedDestructiveCount++
			}
		}
		if approvableCount != 2 || rejectedDestructiveCount != 2 {
			t.Fatalf("approvable=%d rejectedDestructive=%d, want 2 and 2", approvableCount, rejectedDestructiveCount)
		}
	})

	t.Run("identical_projects_produce_identical_plan_hashes", func(t *testing.T) {
		pool := newPool(t)
		env := newTestEnvelope(t)
		projectSvc := project.NewService(pool)
		authSvc := authctx.NewService(pool, env, projectSvc, nil)
		recorder := audit.NewRecorder(audit.NewStore(env), mask.New(authSvc))
		authSvc.SetAuditor(recorder)

		p1 := seedProject(t, pool, projectSvc)
		p2 := seedProject(t, pool, projectSvc)
		for _, pid := range []uuid.UUID{p1, p2} {
			if _, err := authSvc.Register(ctx, pid, "op-1", authctx.RegisterInput{
				Name:           "userA",
				Kind:           authctx.KindBearer,
				Secret:         authctx.NewSecretString("different-secret-" + pid.String()),
				KnownObjectIDs: map[string][]string{"order": {"ord-1"}},
			}); err != nil {
				t.Fatal(err)
			}
		}

		safeChk := plantest.NewSafe()
		reg, err := checks.NewRegistry(safeChk)
		if err != nil {
			t.Fatal(err)
		}
		planRepo := plan.NewRepository(pool)
		planner := plan.NewPlanner(reg, newHostPatternScope(t, "api.example.com"))
		step := plan.NewPlanningStep(projectSvc, authSvc, planner, planRepo)

		pipeline := investigation.NewPipeline(investigation.Deps{
			Projects:      projectSvc,
			Sources:       stubSources{dir: makeSourceDir(t), openAPI: []byte(testOpenAPI)},
			Normalizer:    &normalize.Normalizer{},
			Analyzer:      noopAnalyzer{},
			StaticRepo:    static.NewRepository(pool),
			CandidateRepo: investigation.NewCandidateRepository(pool),
			Registry:      reg,
		})
		if regErr := pipeline.RegisterPostStep(step); regErr != nil {
			t.Fatal(regErr)
		}

		runner := jobs.NewRunner(pool, projectSvc)
		runner.Register(investigation.JobKindInvestigate, pipeline.HandleJob)
		runner.Start(ctx)
		t.Cleanup(func() { _ = runner.Shutdown(5 * time.Second) })

		for _, pid := range []uuid.UUID{p1, p2} {
			gotP := runPipelineJob(t, pool, projectSvc, runner, pid)
			if gotP.State != project.StateAwaitingApproval {
				t.Fatalf("project %s state = %q, want awaiting_approval", pid, gotP.State)
			}
		}

		plans1, err := planRepo.ListMapByProject(ctx, nil, p1)
		if err != nil {
			t.Fatal(err)
		}
		plans2, err := planRepo.ListMapByProject(ctx, nil, p2)
		if err != nil {
			t.Fatal(err)
		}
		if len(plans1) == 0 || len(plans1) != len(plans2) {
			t.Fatalf("plan counts differ: %d vs %d", len(plans1), len(plans2))
		}
		for cid, pl1 := range plans1 {
			pl2, ok := plans2[cid]
			if !ok {
				t.Fatalf("candidate %s missing in project 2", cid)
			}
			if pl1.PlanHash != pl2.PlanHash {
				t.Fatalf("candidate %s plan hash mismatch: %s vs %s", cid, pl1.PlanHash, pl2.PlanHash)
			}
		}
	})
}
