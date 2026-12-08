package jobs_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/db/dbtest"
	"github.com/sudabon/whiteknight/internal/jobs"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/server"
)

var testSuite *dbtest.Suite

func TestMain(m *testing.M) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	suite, err := dbtest.NewSuite(ctx)
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to start dbtest suite: %v\n", err)
		os.Exit(1)
	}
	testSuite = suite

	code := m.Run()

	closeCtx, closeCancel := context.WithTimeout(context.Background(), 30*time.Second)
	_ = suite.Close(closeCtx)
	closeCancel()

	os.Exit(code)
}

func seedInvestigatingProject(t *testing.T, pool *pgxpool.Pool, svc *project.Service, name string) *project.Project {
	t.Helper()
	ctx := context.Background()
	var p *project.Project
	err := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
		var err error
		p, err = svc.CreateTx(txCtx, tx, project.Metadata{
			Name:                  name,
			StartURL:              "https://shop.example.com/",
			AllowedAPIDomains:     []string{"api.shop.example.com"},
			AllowedInternalCIDRs:  []string{},
			RateLimitRPS:          5,
			MaxConcurrency:        2,
			RequestTimeoutSeconds: 30,
		}, "alice", nil)
		if err != nil {
			return err
		}
		_, err = svc.TransitionTx(txCtx, tx, project.TransitionRequest{
			ProjectID: p.ID,
			From:      []project.State{project.StateCreated},
			To:        project.StateInvestigating,
			Actor:     "alice",
		})
		return err
	})
	if err != nil {
		t.Fatalf("seedInvestigatingProject: %v", err)
	}
	return p
}

func waitForJobStatus(t *testing.T, pool *pgxpool.Pool, jobID uuid.UUID, want jobs.Status) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var st string
		err := pool.QueryRow(context.Background(), `SELECT status FROM jobs WHERE id = $1`, jobID).Scan(&st)
		if err == nil && jobs.Status(st) == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	var st string
	_ = pool.QueryRow(context.Background(), `SELECT status FROM jobs WHERE id = $1`, jobID).Scan(&st)
	t.Fatalf("timed out waiting for job %s status=%s (current=%s)", jobID, want, st)
}

func TestJobs_OneActivePerProject(t *testing.T) {
	ctx := context.Background()
	pool, _ := testSuite.NewDB(t)
	svc := project.NewService(pool)
	runner := jobs.NewRunner(pool, svc)
	p := seedInvestigatingProject(t, pool, svc, "one-active")

	err := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
		_, err := runner.Enqueue(txCtx, tx, p.ID, "investigate", map[string]string{"step": "1"})
		return err
	})
	if err != nil {
		t.Fatalf("first Enqueue: %v", err)
	}

	err = db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
		_, enqErr := runner.Enqueue(txCtx, tx, p.ID, "investigate", map[string]string{"step": "2"})
		return enqErr
	})
	if err == nil {
		t.Fatal("expected unique index violation on second queued job for same project")
	}
}

func TestRunner_RunsEnqueuedJob(t *testing.T) {
	ctx := context.Background()
	pool, _ := testSuite.NewDB(t)
	svc := project.NewService(pool)
	runner := jobs.NewRunner(pool, svc, jobs.WithConcurrency(2), jobs.WithLogger(server.NewLogger(&bytes.Buffer{}, slog.LevelDebug)))

	ran := make(chan jobs.Job, 1)
	runner.Register("investigate", func(jCtx context.Context, j jobs.Job) error {
		if _, err := svc.Transition(jCtx, project.TransitionRequest{
			ProjectID: j.ProjectID,
			From:      []project.State{project.StateInvestigating},
			To:        project.StateAwaitingApproval,
			Actor:     project.SystemActor,
		}); err != nil {
			return err
		}
		ran <- j
		return nil
	})

	runner.Start(ctx)
	t.Cleanup(func() { _ = runner.Shutdown(5 * time.Second) })

	p := seedInvestigatingProject(t, pool, svc, "run-ok")
	var jobID uuid.UUID
	err := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
		var err error
		jobID, err = runner.Enqueue(txCtx, tx, p.ID, "investigate", map[string]string{"hello": "world"})
		return err
	})
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	select {
	case got := <-ran:
		if got.ID != jobID || got.ProjectID != p.ID {
			t.Errorf("handler received unexpected job: %+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for job execution")
	}

	waitForJobStatus(t, pool, jobID, jobs.StatusSucceeded)

	proj, err := svc.Get(ctx, p.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if proj.State != project.StateAwaitingApproval {
		t.Errorf("project state = %s, want awaiting_approval", proj.State)
	}
}

func TestRunner_EnqueueRolledBackNotRun(t *testing.T) {
	ctx := context.Background()
	pool, _ := testSuite.NewDB(t)
	svc := project.NewService(pool)
	runner := jobs.NewRunner(pool, svc, jobs.WithPollInterval(50*time.Millisecond), jobs.WithLogger(server.NewLogger(&bytes.Buffer{}, slog.LevelInfo)))

	var called atomic.Int32
	runner.Register("investigate", func(_ context.Context, _ jobs.Job) error {
		called.Add(1)
		return nil
	})

	runner.Start(ctx)
	t.Cleanup(func() { _ = runner.Shutdown(5 * time.Second) })

	p := seedInvestigatingProject(t, pool, svc, "rollback-job")
	rollbackErr := errors.New("abort tx")
	err := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
		if _, err := runner.Enqueue(txCtx, tx, p.ID, "investigate", nil); err != nil {
			return err
		}
		return rollbackErr
	})
	if !errors.Is(err, rollbackErr) {
		t.Fatalf("WithTx err = %v, want rollbackErr", err)
	}

	time.Sleep(200 * time.Millisecond)
	if called.Load() != 0 {
		t.Fatalf("rolled-back job ran %d times, want 0", called.Load())
	}
}

func TestRunner_FailureTransitionsProject(t *testing.T) {
	ctx := context.Background()
	pool, _ := testSuite.NewDB(t)
	svc := project.NewService(pool)
	runner := jobs.NewRunner(pool, svc, jobs.WithLogger(server.NewLogger(&bytes.Buffer{}, slog.LevelInfo)))

	runner.Register("domain_fail", func(_ context.Context, _ jobs.Job) error {
		return jobs.Failure{Code: "openapi_invalid", Message: "missing paths field"}
	})
	runner.Register("unexpected_err", func(_ context.Context, _ jobs.Job) error {
		return errors.New("SECRET_SQL_ERROR_TEXT_DO_NOT_EXPOSE")
	})

	runner.Start(ctx)
	t.Cleanup(func() { _ = runner.Shutdown(5 * time.Second) })

	// Domain failure
	p1 := seedInvestigatingProject(t, pool, svc, "domain-fail")
	var j1 uuid.UUID
	if err := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
		var err error
		j1, err = runner.Enqueue(txCtx, tx, p1.ID, "domain_fail", nil)
		return err
	}); err != nil {
		t.Fatalf("Enqueue j1: %v", err)
	}
	waitForJobStatus(t, pool, j1, jobs.StatusFailed)

	got1, err := svc.Get(ctx, p1.ID)
	if err != nil {
		t.Fatalf("Get p1: %v", err)
	}
	if got1.State != project.StateFailed || got1.Failure == nil || got1.Failure.Code != "openapi_invalid" || got1.Failure.Message != "missing paths field" {
		t.Fatalf("p1 = %+v, want failed/openapi_invalid", got1)
	}
	if lastTr := got1.Transitions[len(got1.Transitions)-1]; lastTr.Actor != project.SystemActor {
		t.Errorf("last transition actor = %q, want system", lastTr.Actor)
	}

	// Unexpected error
	p2 := seedInvestigatingProject(t, pool, svc, "unexpected-err")
	var j2 uuid.UUID
	if txErr := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
		var enqErr error
		j2, enqErr = runner.Enqueue(txCtx, tx, p2.ID, "unexpected_err", nil)
		return enqErr
	}); txErr != nil {
		t.Fatalf("Enqueue j2: %v", txErr)
	}
	waitForJobStatus(t, pool, j2, jobs.StatusFailed)

	got2, err := svc.Get(ctx, p2.ID)
	if err != nil {
		t.Fatalf("Get p2: %v", err)
	}
	if got2.State != project.StateFailed || got2.Failure == nil || got2.Failure.Code != "internal_error" {
		t.Fatalf("p2 = %+v, want failed/internal_error", got2)
	}
	if strings.Contains(got2.Failure.Message, "SECRET_SQL_ERROR_TEXT_DO_NOT_EXPOSE") {
		t.Errorf("failure.message leaked original error: %q", got2.Failure.Message)
	}
}

func TestRunner_PanicInternalError(t *testing.T) {
	ctx := context.Background()
	pool, _ := testSuite.NewDB(t)
	svc := project.NewService(pool)
	var logBuf bytes.Buffer
	runner := jobs.NewRunner(pool, svc, jobs.WithLogger(server.NewLogger(&logBuf, slog.LevelInfo)))

	runner.Register("panicker", func(_ context.Context, _ jobs.Job) error {
		panic("SECRET_PANIC_DETAIL_XYZ")
	})

	runner.Start(ctx)
	t.Cleanup(func() { _ = runner.Shutdown(5 * time.Second) })

	p := seedInvestigatingProject(t, pool, svc, "panic-app")
	var jobID uuid.UUID
	if err := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
		var err error
		jobID, err = runner.Enqueue(txCtx, tx, p.ID, "panicker", nil)
		return err
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	waitForJobStatus(t, pool, jobID, jobs.StatusFailed)

	got, err := svc.Get(ctx, p.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != project.StateFailed || got.Failure == nil || got.Failure.Code != "internal_error" {
		t.Fatalf("project = %+v, want failed/internal_error", got)
	}
	for _, forbidden := range []string{"SECRET_PANIC_DETAIL_XYZ", "goroutine", ".go:"} {
		if strings.Contains(got.Failure.Message, forbidden) {
			t.Errorf("failure.message leaked %q: %q", forbidden, got.Failure.Message)
		}
	}
}

func TestRunner_Cancel(t *testing.T) {
	ctx := context.Background()
	pool, _ := testSuite.NewDB(t)
	svc := project.NewService(pool)
	runner := jobs.NewRunner(pool, svc, jobs.WithPollInterval(50*time.Millisecond), jobs.WithLogger(server.NewLogger(&bytes.Buffer{}, slog.LevelInfo)))
	svc.SetJobCanceller(runner)

	started := make(chan struct{})
	canceledCh := make(chan struct{})
	var skippedCalled atomic.Int32

	runner.Register("blocking", func(jCtx context.Context, _ jobs.Job) error {
		close(started)
		<-jCtx.Done()
		close(canceledCh)
		// Return a Failure even after cancellation: project must remain cancelled.
		return jobs.Failure{Code: "late_failure", Message: "should not overwrite cancelled"}
	})
	runner.Register("never_run", func(_ context.Context, _ jobs.Job) error {
		skippedCalled.Add(1)
		return nil
	})

	// Case 2: queued job for an already-cancelled project must NOT execute.
	pSkipped := seedInvestigatingProject(t, pool, svc, "cancelled-before-start")
	var skippedJobID uuid.UUID
	if err := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
		var err error
		skippedJobID, err = runner.Enqueue(txCtx, tx, pSkipped.ID, "never_run", nil)
		return err
	}); err != nil {
		t.Fatalf("Enqueue skipped: %v", err)
	}
	if _, err := svc.Cancel(ctx, pSkipped.ID, "bob"); err != nil {
		t.Fatalf("Cancel pSkipped: %v", err)
	}

	runner.Start(ctx)
	t.Cleanup(func() { _ = runner.Shutdown(5 * time.Second) })

	waitForJobStatus(t, pool, skippedJobID, jobs.StatusCancelled)
	if skippedCalled.Load() != 0 {
		t.Errorf("queued job for cancelled project executed %d times, want 0", skippedCalled.Load())
	}

	// Case 1 & 3: running handler receives ctx.Done(), returns jobs.Failure, state stays cancelled.
	pRun := seedInvestigatingProject(t, pool, svc, "running-then-cancel")
	var runJobID uuid.UUID
	if err := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
		var err error
		runJobID, err = runner.Enqueue(txCtx, tx, pRun.ID, "blocking", nil)
		return err
	}); err != nil {
		t.Fatalf("Enqueue blocking: %v", err)
	}

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("blocking handler did not start")
	}

	if _, err := svc.Cancel(ctx, pRun.ID, "bob"); err != nil {
		t.Fatalf("Cancel pRun: %v", err)
	}

	select {
	case <-canceledCh:
	case <-time.After(5 * time.Second):
		t.Fatal("blocking handler did not receive ctx.Done()")
	}

	waitForJobStatus(t, pool, runJobID, jobs.StatusCancelled)

	got, err := svc.Get(ctx, pRun.ID)
	if err != nil {
		t.Fatalf("Get pRun: %v", err)
	}
	if got.State != project.StateCancelled || got.Failure != nil {
		t.Errorf("project after cancel = (state=%s, failure=%+v), want (cancelled, nil)", got.State, got.Failure)
	}
}

func TestRecover_InterruptsQueuedAndRunningAndPreservesIdle(t *testing.T) {
	ctx := context.Background()
	pool, _ := testSuite.NewDB(t)
	svc := project.NewService(pool)

	// 1. Project with queued job
	pQueued := seedInvestigatingProject(t, pool, svc, "queued-proj")
	// 2. Project with running job
	pRunning := seedInvestigatingProject(t, pool, svc, "running-proj")
	// 3. Idle project in created
	var pCreated *project.Project
	// 4. Idle project in awaiting_approval
	pAwaiting := seedInvestigatingProject(t, pool, svc, "awaiting-proj")
	if _, err := svc.Transition(ctx, project.TransitionRequest{
		ProjectID: pAwaiting.ID,
		From:      []project.State{project.StateInvestigating},
		To:        project.StateAwaitingApproval,
		Actor:     project.SystemActor,
	}); err != nil {
		t.Fatalf("transition pAwaiting: %v", err)
	}

	if err := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
		var err error
		pCreated, err = svc.CreateTx(txCtx, tx, project.Metadata{
			Name:                  "created-proj",
			StartURL:              "https://shop.example.com/",
			AllowedAPIDomains:     []string{"api.shop.example.com"},
			AllowedInternalCIDRs:  []string{},
			RateLimitRPS:          5,
			MaxConcurrency:        2,
			RequestTimeoutSeconds: 30,
		}, "alice", nil)
		return err
	}); err != nil {
		t.Fatalf("create pCreated: %v", err)
	}

	runner := jobs.NewRunner(pool, svc, jobs.WithPollInterval(50*time.Millisecond), jobs.WithLogger(server.NewLogger(&bytes.Buffer{}, slog.LevelInfo)))
	var jQueued, jRunning uuid.UUID
	if err := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
		var err error
		jQueued, err = runner.Enqueue(txCtx, tx, pQueued.ID, "investigate", nil)
		if err != nil {
			return err
		}
		jRunning, err = runner.Enqueue(txCtx, tx, pRunning.ID, "investigate", nil)
		return err
	}); err != nil {
		t.Fatalf("enqueue jobs: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE jobs SET status = 'running', started_at = now() WHERE id = $1`, jRunning); err != nil {
		t.Fatalf("force running status: %v", err)
	}

	var handlerCalls atomic.Int32
	runner.Register("investigate", func(_ context.Context, _ jobs.Job) error {
		handlerCalls.Add(1)
		return nil
	})

	if err := runner.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}

	// Start runner afterwards and ensure recovered jobs are NOT re-executed.
	runner.Start(ctx)
	t.Cleanup(func() { _ = runner.Shutdown(5 * time.Second) })
	time.Sleep(150 * time.Millisecond)

	if handlerCalls.Load() != 0 {
		t.Fatalf("recovered jobs were re-executed %d times", handlerCalls.Load())
	}

	for _, id := range []uuid.UUID{jQueued, jRunning} {
		var st string
		if err := pool.QueryRow(ctx, `SELECT status FROM jobs WHERE id = $1`, id).Scan(&st); err != nil {
			t.Fatalf("query job %s: %v", id, err)
		}
		if jobs.Status(st) != jobs.StatusInterrupted {
			t.Errorf("job %s status = %s, want interrupted", id, st)
		}
	}

	for _, id := range []uuid.UUID{pQueued.ID, pRunning.ID} {
		got, err := svc.Get(ctx, id)
		if err != nil {
			t.Fatalf("Get %s: %v", id, err)
		}
		if got.State != project.StateFailed || got.Failure == nil || got.Failure.Code != "interrupted" {
			t.Errorf("project %s = (state=%s, failure=%+v), want failed/interrupted", id, got.State, got.Failure)
		}
		if last := got.Transitions[len(got.Transitions)-1]; last.Actor != project.SystemActor {
			t.Errorf("project %s last actor = %q, want system", id, last.Actor)
		}
	}

	gotCreated, err := svc.Get(ctx, pCreated.ID)
	if err != nil || gotCreated.State != project.StateCreated {
		t.Errorf("created project changed: state=%v err=%v", gotCreated.State, err)
	}
	gotAwaiting, err := svc.Get(ctx, pAwaiting.ID)
	if err != nil || gotAwaiting.State != project.StateAwaitingApproval {
		t.Errorf("awaiting_approval project changed: state=%v err=%v", gotAwaiting.State, err)
	}
}

func TestShutdown_LeavesRunningJobAsRunning(t *testing.T) {
	ctx := context.Background()
	pool, _ := testSuite.NewDB(t)
	svc := project.NewService(pool)
	runner := jobs.NewRunner(pool, svc, jobs.WithLogger(server.NewLogger(&bytes.Buffer{}, slog.LevelInfo)))

	started := make(chan struct{})
	runner.Register("long_job", func(jCtx context.Context, _ jobs.Job) error {
		close(started)
		<-jCtx.Done()
		return jCtx.Err()
	})

	runner.Start(ctx)

	p := seedInvestigatingProject(t, pool, svc, "shutdown-proj")
	var jobID uuid.UUID
	if err := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
		var err error
		jobID, err = runner.Enqueue(txCtx, tx, p.ID, "long_job", nil)
		return err
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not start")
	}

	if err := runner.Shutdown(5 * time.Second); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	var st string
	if err := pool.QueryRow(ctx, `SELECT status FROM jobs WHERE id = $1`, jobID).Scan(&st); err != nil {
		t.Fatalf("query job status: %v", err)
	}
	if jobs.Status(st) != jobs.StatusRunning {
		t.Errorf("job status after shutdown = %s, want running", st)
	}

	got, err := svc.Get(ctx, p.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != project.StateInvestigating {
		t.Errorf("project state after shutdown = %s, want investigating", got.State)
	}
}
