package approval_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/project"
)

func TestMigrationCandidateApprovals(t *testing.T) {
	ctx := context.Background()
	pool := newEmptyPool(t)

	assertTable := func(want bool) {
		t.Helper()
		var exists bool
		if err := pool.QueryRow(ctx, `SELECT to_regclass('public.candidate_approvals') IS NOT NULL`).Scan(&exists); err != nil {
			t.Fatalf("check table candidate_approvals: %v", err)
		}
		if exists != want {
			t.Fatalf("candidate_approvals exists = %t, want %t", exists, want)
		}
	}

	// 1. Up
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatalf("initial Migrate: %v", err)
	}
	assertTable(true)

	// 2. Down (roll back 20261205000008)
	sqlDB := stdlib.OpenDBFromPool(pool)
	t.Cleanup(func() { _ = sqlDB.Close() })

	provider, err := goose.NewProvider(
		goose.DialectPostgres,
		sqlDB,
		os.DirFS("../db/migrations"),
		goose.WithAllowOutofOrder(true),
	)
	if err != nil {
		t.Fatalf("new goose provider: %v", err)
	}
	if _, downErr := provider.DownTo(ctx, 20261205000007); downErr != nil {
		t.Fatalf("goose DownTo: %v", downErr)
	}
	assertTable(false)

	// 3. Up again
	if upErr := db.Migrate(ctx, pool); upErr != nil {
		t.Fatalf("re-apply Migrate: %v", upErr)
	}
	assertTable(true)

	// 4. Partial unique index check: two active approvals for the same candidate must fail (23505).
	projectSvc := project.NewService(pool)
	projectID := seedProject(t, pool, projectSvc)
	seedCandidate(t, pool, projectID, "c-1", "x_safe", "GET /items")

	now := time.Now().UTC()
	insertApproval := func() error {
		_, execErr := pool.Exec(ctx, `
			INSERT INTO candidate_approvals (
				id, project_id, candidate_id, plan_hash, via, destructive_confirmed,
				approved_by, approved_at
			) VALUES ($1, $2, $3, 'h1', 'candidate', false, 'op-1', $4)`,
			uuid.New(), projectID, "c-1", now,
		)
		return execErr
	}

	if firstErr := insertApproval(); firstErr != nil {
		t.Fatalf("first active approval insert: %v", firstErr)
	}
	err = insertApproval()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("second active approval err = %v, want unique_violation (23505)", err)
	}
}
