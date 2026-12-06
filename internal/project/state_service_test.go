package project_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/db/dbtest"
	"github.com/sudabon/whiteknight/internal/project"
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

func seedProject(t *testing.T, svc *project.Service, pool *pgxpool.Pool, name, actor string) *project.Project {
	t.Helper()
	var created *project.Project
	err := db.WithTx(context.Background(), pool, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		created, err = svc.CreateTx(ctx, tx, project.Metadata{
			Name:                  name,
			StartURL:              "https://shop.example.com/",
			AllowedAPIDomains:     []string{"api.shop.example.com"},
			AllowedInternalCIDRs:  []string{},
			RateLimitRPS:          5,
			MaxConcurrency:        2,
			RequestTimeoutSeconds: 30,
		}, actor, nil)
		return err
	})
	if err != nil {
		t.Fatalf("seedProject %s: %v", name, err)
	}
	return created
}

func TestSchema_Constraints(t *testing.T) {
	ctx := context.Background()
	pool, _ := testSuite.NewDB(t)
	now := time.Now().UTC()

	t.Run("failed_without_failure_code_rejected", func(t *testing.T) {
		_, err := pool.Exec(ctx, `
			INSERT INTO projects (
				id, name, start_url, allowed_api_domains, allowed_internal_cidrs,
				rate_limit_rps, max_concurrency, request_timeout_seconds,
				state, failure_code, failure_message,
				created_by, created_at, updated_at, state_changed_at
			) VALUES (
				$1, 'p1', 'https://example.com', ARRAY['example.com'], '{}',
				5, 2, 30,
				'failed', NULL, 'oops',
				'alice', $2, $2, $2
			)`, uuid.New(), now)
		if err == nil {
			t.Fatal("expected CHECK constraint failure when state='failed' and failure_code IS NULL")
		}
	})

	t.Run("undefined_state_rejected", func(t *testing.T) {
		_, err := pool.Exec(ctx, `
			INSERT INTO projects (
				id, name, start_url, allowed_api_domains, allowed_internal_cidrs,
				rate_limit_rps, max_concurrency, request_timeout_seconds,
				state, failure_code, failure_message,
				created_by, created_at, updated_at, state_changed_at
			) VALUES (
				$1, 'p2', 'https://example.com', ARRAY['example.com'], '{}',
				5, 2, 30,
				'running', NULL, NULL,
				'alice', $2, $2, $2
			)`, uuid.New(), now)
		if err == nil {
			t.Fatal("expected CHECK constraint failure for undefined state 'running'")
		}
	})
}

func TestTransitionTable(t *testing.T) {
	allowed := map[[2]project.State]bool{
		{project.StateCreated, project.StateInvestigating}:          true,
		{project.StateCreated, project.StateCancelled}:              true,
		{project.StateInvestigating, project.StateAwaitingApproval}: true,
		{project.StateInvestigating, project.StateCancelled}:        true,
		{project.StateInvestigating, project.StateFailed}:           true,
		{project.StateAwaitingApproval, project.StateVerifying}:     true,
		{project.StateAwaitingApproval, project.StateCancelled}:     true,
		{project.StateVerifying, project.StateReporting}:            true,
		{project.StateVerifying, project.StateCancelled}:            true,
		{project.StateVerifying, project.StateFailed}:               true,
		{project.StateReporting, project.StateDone}:                 true,
		{project.StateReporting, project.StateCancelled}:            true,
		{project.StateReporting, project.StateFailed}:               true,
	}

	if len(project.AllStates) != 8 {
		t.Fatalf("len(AllStates) = %d, want 8", len(project.AllStates))
	}

	for _, from := range project.AllStates {
		for _, to := range project.AllStates {
			got := project.CanTransition(from, to)
			want := allowed[[2]project.State{from, to}]
			if got != want {
				t.Errorf("CanTransition(%q, %q) = %v, want %v", from, to, got, want)
			}
		}
	}
}

func TestRepo_List(t *testing.T) {
	ctx := context.Background()
	pool, _ := testSuite.NewDB(t)

	baseTime := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	var tick atomic.Int64
	svc := project.NewService(pool, project.WithClock(func() time.Time {
		n := tick.Add(1)
		return baseTime.Add(time.Duration(n) * time.Second)
	}))

	p1 := seedProject(t, svc, pool, "p1", "alice")
	p2 := seedProject(t, svc, pool, "p2", "alice")
	p3 := seedProject(t, svc, pool, "p3", "bob")

	// Cancel p2 so we can test state filtering as well.
	if _, err := svc.Cancel(ctx, p2.ID, "bob"); err != nil {
		t.Fatalf("Cancel p2: %v", err)
	}

	page1, err := svc.List(ctx, project.ListParams{Limit: 2})
	if err != nil {
		t.Fatalf("List page 1: %v", err)
	}
	if len(page1.Items) != 2 {
		t.Fatalf("page 1 len = %d, want 2", len(page1.Items))
	}
	if page1.Items[0].ID != p3.ID || page1.Items[1].ID != p2.ID {
		t.Errorf("page 1 order = [%s, %s], want [%s, %s]", page1.Items[0].ID, page1.Items[1].ID, p3.ID, p2.ID)
	}
	if page1.NextCursor == nil {
		t.Fatal("expected non-nil NextCursor on page 1")
	}

	page2, err := svc.List(ctx, project.ListParams{Limit: 2, Cursor: *page1.NextCursor})
	if err != nil {
		t.Fatalf("List page 2: %v", err)
	}
	if len(page2.Items) != 1 || page2.Items[0].ID != p1.ID {
		t.Fatalf("page 2 items = %+v, want [%s]", page2.Items, p1.ID)
	}
	if page2.NextCursor != nil {
		t.Errorf("page 2 NextCursor = %v, want nil", *page2.NextCursor)
	}

	// Filter by state=cancelled.
	cancelled := project.StateCancelled
	filtered, err := svc.List(ctx, project.ListParams{State: &cancelled, Limit: 10})
	if err != nil {
		t.Fatalf("List filtered: %v", err)
	}
	if len(filtered.Items) != 1 || filtered.Items[0].ID != p2.ID {
		t.Errorf("filtered items = %+v, want [%s]", filtered.Items, p2.ID)
	}

	// Tampered / malformed cursor returns ErrInvalidCursor.
	for _, bad := range []string{"!!!not-base64!!!", "e30", "bm90LWpzb24"} {
		if _, err := svc.List(ctx, project.ListParams{Cursor: bad}); !errors.Is(err, project.ErrInvalidCursor) {
			t.Errorf("List(cursor=%q) err = %v, want ErrInvalidCursor", bad, err)
		}
	}
}

func TestTransition_RulesHooksConcurrencyAndTruncation(t *testing.T) {
	ctx := context.Background()

	t.Run("allowed_rejected_terminal_and_truncation", func(t *testing.T) {
		pool, _ := testSuite.NewDB(t)
		svc := project.NewService(pool)
		p := seedProject(t, svc, pool, "app", "alice")

		// Rejected transition from created -> verifying includes current state.
		_, err := svc.Transition(ctx, project.TransitionRequest{
			ProjectID: p.ID,
			To:        project.StateVerifying,
			Actor:     "alice",
		})
		var invErr *project.ErrInvalidState
		if !errors.As(err, &invErr) || invErr.Current != project.StateCreated {
			t.Fatalf("err = %v, want ErrInvalidState{Current: created}", err)
		}

		// Allowed transition: created -> investigating.
		if _, err = svc.Transition(ctx, project.TransitionRequest{
			ProjectID: p.ID,
			From:      []project.State{project.StateCreated},
			To:        project.StateInvestigating,
			Actor:     "alice",
		}); err != nil {
			t.Fatalf("created -> investigating: %v", err)
		}

		// Transition to failed with 1001-rune message gets truncated to 1000 runes.
		longMsg := strings.Repeat("あ", 1001)
		if _, err = svc.Transition(ctx, project.TransitionRequest{
			ProjectID: p.ID,
			From:      []project.State{project.StateInvestigating},
			To:        project.StateFailed,
			Actor:     project.SystemActor,
			Failure:   &project.Failure{Code: "openapi_invalid", Message: longMsg},
		}); err != nil {
			t.Fatalf("investigating -> failed: %v", err)
		}

		got, err := svc.Get(ctx, p.ID)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.State != project.StateFailed || got.Failure == nil || got.Failure.Code != "openapi_invalid" {
			t.Fatalf("unexpected project state: %+v", got)
		}
		if utf8.RuneCountInString(got.Failure.Message) != 1000 {
			t.Errorf("failure message rune count = %d, want 1000", utf8.RuneCountInString(got.Failure.Message))
		}

		// Terminal state rejects any further transitions.
		_, err = svc.Transition(ctx, project.TransitionRequest{
			ProjectID: p.ID,
			To:        project.StateCancelled,
			Actor:     "bob",
		})
		if !errors.As(err, &invErr) || invErr.Current != project.StateFailed {
			t.Fatalf("terminal transition err = %v, want ErrInvalidState{Current: failed}", err)
		}
	})

	t.Run("hook_error_rolls_back", func(t *testing.T) {
		pool, _ := testSuite.NewDB(t)
		svc := project.NewService(pool)
		p := seedProject(t, svc, pool, "hook-app", "alice")

		hookBoom := errors.New("audit write failed")
		svc.AddTransitionHook(project.TransitionHookFunc(func(_ context.Context, _ pgx.Tx, _ project.Transition) error {
			return hookBoom
		}))

		_, err := svc.Transition(ctx, project.TransitionRequest{
			ProjectID: p.ID,
			To:        project.StateCancelled,
			Actor:     "bob",
		})
		if !errors.Is(err, hookBoom) {
			t.Fatalf("err = %v, want hookBoom", err)
		}

		got, err := svc.Get(ctx, p.ID)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.State != project.StateCreated || len(got.Transitions) != 1 {
			t.Errorf("state/transitions mutated despite hook failure: state=%s transitions=%d", got.State, len(got.Transitions))
		}
	})

	t.Run("concurrent_cancel_only_one_wins", func(t *testing.T) {
		pool, _ := testSuite.NewDB(t)
		svc := project.NewService(pool)
		p := seedProject(t, svc, pool, "race-app", "alice")

		const workers = 10
		var wg sync.WaitGroup
		var succeeded atomic.Int32
		var invalidState atomic.Int32
		var otherErr atomic.Int32

		start := make(chan struct{})
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, err := svc.Transition(ctx, project.TransitionRequest{
					ProjectID: p.ID,
					From:      project.NonTerminalStates,
					To:        project.StateCancelled,
					Actor:     "bob",
				})
				if err == nil {
					succeeded.Add(1)
					return
				}
				var inv *project.ErrInvalidState
				if errors.As(err, &inv) {
					invalidState.Add(1)
					return
				}
				otherErr.Add(1)
			}()
		}
		close(start)
		wg.Wait()

		if succeeded.Load() != 1 || invalidState.Load() != workers-1 || otherErr.Load() != 0 {
			t.Fatalf("results: ok=%d invalid_state=%d other=%d, want 1 / %d / 0",
				succeeded.Load(), invalidState.Load(), otherErr.Load(), workers-1)
		}

		got, err := svc.Get(ctx, p.ID)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.State != project.StateCancelled || len(got.Transitions) != 2 {
			t.Errorf("expected state=cancelled and 2 transitions, got state=%s transitions=%d", got.State, len(got.Transitions))
		}
	})
}

func TestTransitionTx_CallerRollbackRevertsAll(t *testing.T) {
	ctx := context.Background()
	pool, _ := testSuite.NewDB(t)
	svc := project.NewService(pool)
	p := seedProject(t, svc, pool, "tx-app", "alice")

	if _, err := pool.Exec(ctx, `CREATE TABLE side_items (id INT PRIMARY KEY)`); err != nil {
		t.Fatalf("create side table: %v", err)
	}

	rollbackErr := errors.New("abort caller tx")
	err := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
		if _, err := svc.TransitionTx(txCtx, tx, project.TransitionRequest{
			ProjectID: p.ID,
			From:      []project.State{project.StateCreated},
			To:        project.StateInvestigating,
			Actor:     "alice",
		}); err != nil {
			return err
		}
		if _, err := tx.Exec(txCtx, `INSERT INTO side_items (id) VALUES (1)`); err != nil {
			return err
		}
		return rollbackErr
	})
	if !errors.Is(err, rollbackErr) {
		t.Fatalf("WithTx err = %v, want rollbackErr", err)
	}

	got, err := svc.Get(ctx, p.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.State != project.StateCreated || len(got.Transitions) != 1 {
		t.Errorf("project mutated despite rollback: state=%s transitions=%d", got.State, len(got.Transitions))
	}

	var sideCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM side_items`).Scan(&sideCount); err != nil {
		t.Fatalf("count side_items: %v", err)
	}
	if sideCount != 0 {
		t.Errorf("side_items count = %d, want 0", sideCount)
	}
}

func TestLockState_NotFoundAndSerializesTransition(t *testing.T) {
	ctx := context.Background()
	pool, _ := testSuite.NewDB(t)
	svc := project.NewService(pool)
	p := seedProject(t, svc, pool, "lock-app", "alice")

	t.Run("not_found", func(t *testing.T) {
		err := db.WithTx(ctx, pool, func(txCtx context.Context, tx pgx.Tx) error {
			_, err := svc.LockState(txCtx, tx, uuid.New())
			return err
		})
		if !errors.Is(err, project.ErrNotFound) {
			t.Fatalf("LockState unknown ID err = %v, want ErrNotFound", err)
		}
	})

	t.Run("blocks_concurrent_transition_until_commit", func(t *testing.T) {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin tx: %v", err)
		}
		defer func() {
			_ = tx.Rollback(ctx)
		}()

		st, err := svc.LockState(ctx, tx, p.ID)
		if err != nil || st != project.StateCreated {
			t.Fatalf("LockState = (%q, %v), want (created, nil)", st, err)
		}

		done := make(chan error, 1)
		go func() {
			_, tErr := svc.Transition(ctx, project.TransitionRequest{
				ProjectID: p.ID,
				From:      []project.State{project.StateCreated},
				To:        project.StateCancelled,
				Actor:     "bob",
			})
			done <- tErr
		}()

		select {
		case err := <-done:
			t.Fatalf("Transition finished before LockState tx committed (err=%v)", err)
		case <-time.After(150 * time.Millisecond):
			// Expected: Transition is blocked waiting for the row lock.
		}

		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit lock tx: %v", err)
		}

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Transition failed after lock released: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Transition did not finish after LockState tx committed")
		}
	})
}
