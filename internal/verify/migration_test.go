package verify_test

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

func TestMigration_VerificationTables(t *testing.T) {
	ctx := context.Background()
	pool := newEmptyPool(t)

	tables := []string{"verification_runs", "verification_items", "findings", "finding_exchanges"}
	assertTables := func(want bool) {
		t.Helper()
		for _, tbl := range tables {
			var exists bool
			if err := pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, "public."+tbl).Scan(&exists); err != nil {
				t.Fatalf("check table %s: %v", tbl, err)
			}
			if exists != want {
				t.Fatalf("table %s exists = %t, want %t", tbl, exists, want)
			}
		}
	}

	// 1. Up
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatalf("initial Migrate: %v", err)
	}
	assertTables(true)

	// 2. Down (roll back 20261205000009)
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
	if _, downErr := provider.DownTo(ctx, 20261205000008); downErr != nil {
		t.Fatalf("goose DownTo: %v", downErr)
	}
	assertTables(false)

	// 3. Up again
	if upErr := db.Migrate(ctx, pool); upErr != nil {
		t.Fatalf("re-apply Migrate: %v", upErr)
	}
	assertTables(true)

	// 4. Constraint checks
	projectSvc := project.NewService(pool)
	projectID := seedProject(t, pool, projectSvc)
	seedCandidate(t, pool, projectID, "c-1", "bola", "GET /orders/{id}")

	now := time.Now().UTC()
	runID := uuid.New()
	if _, execErr := pool.Exec(ctx, `
		INSERT INTO verification_runs (id, project_id, started_by, started_at)
		VALUES ($1, $2, 'op-1', $3)`,
		runID, projectID, now,
	); execErr != nil {
		t.Fatalf("insert verification_run: %v", execErr)
	}

	// 4a. Duplicate verification_runs.project_id must fail (23505).
	_, err = pool.Exec(ctx, `
		INSERT INTO verification_runs (id, project_id, started_by, started_at)
		VALUES ($1, $2, 'op-1', $3)`,
		uuid.New(), projectID, now,
	)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("duplicate verification_runs.project_id err = %v, want unique_violation (23505)", err)
	}

	// 4b. Invalid verdict CHECK violation must fail (23514).
	_, err = pool.Exec(ctx, `
		INSERT INTO findings (
			id, project_id, run_id, candidate_id, class, endpoint_id,
			source_file, source_line, tentative_severity, destructive,
			verdict, plan_hash, exchange_count, started_at, finished_at,
			detail_ciphertext, detail_key_id
		) VALUES ($1, $2, $3, 'c-1', 'bola', 'GET /orders/{id}',
		          'app.go', 10, 'high', false,
		          'maybe', 'h1', 0, $4, $4, $5, 'k1')`,
		uuid.New(), projectID, runID, now, []byte("cipher"),
	)
	pgErr = nil
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("invalid verdict err = %v, want check_violation (23514)", err)
	}

	// 4c. Valid finding insert succeeds, then duplicate (project_id, candidate_id) must fail (23505).
	insertFinding := func() error {
		_, execErr := pool.Exec(ctx, `
			INSERT INTO findings (
				id, project_id, run_id, candidate_id, class, endpoint_id,
				source_file, source_line, tentative_severity, destructive,
				verdict, plan_hash, exchange_count, started_at, finished_at,
				detail_ciphertext, detail_key_id
			) VALUES ($1, $2, $3, 'c-1', 'bola', 'GET /orders/{id}',
			          'app.go', 10, 'high', false,
			          'inconclusive', 'h1', 0, $4, $4, $5, 'k1')`,
			uuid.New(), projectID, runID, now, []byte("cipher"),
		)
		return execErr
	}
	if firstErr := insertFinding(); firstErr != nil {
		t.Fatalf("first finding insert: %v", firstErr)
	}
	err = insertFinding()
	pgErr = nil
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("duplicate (project_id, candidate_id) err = %v, want unique_violation (23505)", err)
	}
}
