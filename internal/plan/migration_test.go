package plan_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/project"
)

func TestMigrationCandidatePlans(t *testing.T) {
	ctx := context.Background()
	pool := newEmptyPool(t)

	assertTable := func(want bool) {
		t.Helper()
		var exists bool
		if err := pool.QueryRow(ctx, `SELECT to_regclass('public.candidate_plans') IS NOT NULL`).Scan(&exists); err != nil {
			t.Fatalf("check table candidate_plans: %v", err)
		}
		if exists != want {
			t.Fatalf("candidate_plans exists = %t, want %t", exists, want)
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

	// 4. Constraint check: approvable=true with NULL plan_hash must fail with 23514.
	projectSvc := project.NewService(pool)
	projectID := seedProject(t, pool, projectSvc)
	seedCandidate(t, pool, projectID, "c-1", "x_safe", "GET /items")

	_, err = pool.Exec(ctx, `
		INSERT INTO candidate_plans (
			project_id, candidate_id, approvable, destructive, plan_hash, unapprovable_code, planned_at
		) VALUES ($1, $2, true, false, NULL, NULL, $3)`,
		projectID, "c-1", time.Now().UTC(),
	)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("approvable with NULL plan_hash err = %v, want check_violation (23514)", err)
	}

	// Constraint check: approvable=false with NULL unapprovable_code must fail with 23514.
	_, err = pool.Exec(ctx, `
		INSERT INTO candidate_plans (
			project_id, candidate_id, approvable, destructive, plan_hash, unapprovable_code, planned_at
		) VALUES ($1, $2, false, false, NULL, NULL, $3)`,
		projectID, "c-1", time.Now().UTC(),
	)
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("unapprovable with NULL code err = %v, want check_violation (23514)", err)
	}
}
