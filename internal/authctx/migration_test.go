package authctx_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sudabon/whiteknight/internal/project"
)

func TestMigration_AuthContexts(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	projectSvc := project.NewService(pool)
	projectID := seedProject(t, pool, projectSvc)

	now := time.Now().UTC()
	insertRow := func(name, kind string, headerName, cookieName *string) error {
		_, err := pool.Exec(ctx, `
			INSERT INTO auth_contexts (
				id, project_id, name, kind, header_name, cookie_name,
				secret_ciphertext, known_object_ids, created_by, created_at
			) VALUES ($1, $2, $3, $4, $5, $6, $7, '{}'::jsonb, 'alice', $8)`,
			uuid.New(), projectID, name, kind, headerName, cookieName, []byte("cipher"), now,
		)
		return err
	}

	strPtr := func(s string) *string { return &s }

	t.Run("bearer_with_header_name_rejected", func(t *testing.T) {
		err := insertRow("badBearer", "bearer", strPtr("X-API-Key"), nil)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("got err = %v, want check_violation (23514)", err)
		}
	})

	t.Run("apikey_with_null_header_name_rejected", func(t *testing.T) {
		err := insertRow("badApiKey", "apikey", nil, nil)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("got err = %v, want check_violation (23514)", err)
		}
	})

	t.Run("cookie_with_null_cookie_name_rejected", func(t *testing.T) {
		err := insertRow("badCookie", "cookie", nil, nil)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("got err = %v, want check_violation (23514)", err)
		}
	})

	t.Run("deleted_columns_mismatch_rejected", func(t *testing.T) {
		_, err := pool.Exec(ctx, `
			INSERT INTO auth_contexts (
				id, project_id, name, kind, secret_ciphertext, created_by, created_at, deleted_at
			) VALUES ($1, $2, 'badDel', 'bearer', $3, 'alice', $4, $4)`,
			uuid.New(), projectID, []byte("cipher"), now,
		)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
			t.Fatalf("got err = %v, want check_violation (23514)", err)
		}
	})

	t.Run("active_case_insensitive_unique_and_reregister_after_soft_delete", func(t *testing.T) {
		if err := insertRow("userA", "bearer", nil, nil); err != nil {
			t.Fatalf("insert userA: %v", err)
		}

		// Case-insensitive duplicate while active must fail unique constraint (23505).
		err := insertRow("usera", "bearer", nil, nil)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
			t.Fatalf("insert usera err = %v, want unique_violation (23505)", err)
		}

		// Soft-delete userA.
		if _, err := pool.Exec(ctx, `
			UPDATE auth_contexts SET deleted_by = 'alice', deleted_at = $1
			WHERE project_id = $2 AND name = 'userA' AND deleted_at IS NULL`,
			now.Add(time.Second), projectID,
		); err != nil {
			t.Fatalf("soft delete userA: %v", err)
		}

		// Re-inserting userA after soft delete must succeed.
		if err := insertRow("userA", "bearer", nil, nil); err != nil {
			t.Fatalf("re-insert userA after soft delete: %v", err)
		}
	})
}

func TestLockState_NotFoundAndSerializesTransition(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	projectSvc := project.NewService(pool)

	t.Run("missing_project_returns_ErrNotFound", func(t *testing.T) {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin tx: %v", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()

		_, err = projectSvc.LockState(ctx, tx, uuid.New())
		if !errors.Is(err, project.ErrNotFound) {
			t.Fatalf("LockState(missing) err = %v, want project.ErrNotFound", err)
		}
	})

	t.Run("holds_row_lock_against_concurrent_transition", func(t *testing.T) {
		projectID := seedProject(t, pool, projectSvc)

		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin tx: %v", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()

		st, err := projectSvc.LockState(ctx, tx, projectID)
		if err != nil {
			t.Fatalf("LockState: %v", err)
		}
		if st != project.StateCreated {
			t.Fatalf("state = %q, want created", st)
		}

		done := make(chan error, 1)
		go func() {
			_, trErr := projectSvc.Transition(ctx, project.TransitionRequest{
				ProjectID: projectID,
				From:      []project.State{project.StateCreated},
				To:        project.StateInvestigating,
				Actor:     "alice",
			})
			done <- trErr
		}()

		select {
		case err := <-done:
			t.Fatalf("Transition completed while LockState still held (err=%v)", err)
		case <-time.After(150 * time.Millisecond):
		}

		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit locking tx: %v", err)
		}

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("Transition after unlock failed: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Transition did not finish after locking tx committed")
		}
	})
}

var _ pgx.Tx
