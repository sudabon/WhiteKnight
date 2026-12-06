package report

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
	"github.com/sudabon/whiteknight/internal/db/dbtest"
)

func TestMigrationAppendOnly(t *testing.T) {
	ctx := t.Context()
	setupCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	suite, err := dbtest.NewSuite(setupCtx)
	cancel()
	if err != nil {
		t.Fatalf("start dbtest suite: %v", err)
	}
	t.Cleanup(func() {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer closeCancel()
		if err := suite.Close(closeCtx); err != nil {
			t.Errorf("close dbtest suite: %v", err)
		}
	})
	pool, _ := suite.NewDB(t)
	projectID, reportID := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `
		INSERT INTO projects (id, name, start_url, allowed_api_domains, rate_limit_rps,
			max_concurrency, request_timeout_seconds, state, created_by, created_at, updated_at, state_changed_at)
		VALUES ($1, 'report-test', 'https://api.example.com', '{api.example.com}', 1, 1, 10,
			'reporting', 'alice', now(), now(), now())`, projectID); err != nil {
		t.Fatalf("seed project: %v", err)
	}
	insertGeneration := func(id uuid.UUID, generation int) error {
		_, err := pool.Exec(ctx, `
			INSERT INTO report_generations (project_id, generation, report_id, generated_at, generated_by, schema_version, counts)
			VALUES ($1, $2, $3, now(), 'alice', '1.0', '{"vulnerable":0,"inconclusive":0,"not_vulnerable":0}')`,
			projectID, generation, id)
		return err
	}
	insertArtifact := func(format string, size int64, digest []byte) error {
		_, err := pool.Exec(ctx, `
			INSERT INTO report_artifacts (report_id, format, blob_key, size_bytes, sha256)
			VALUES ($1, $2, 'report-test', $3, $4)`, reportID, format, size, digest)
		return err
	}
	if err := insertGeneration(reportID, 1); err != nil {
		t.Fatalf("insert generation: %v", err)
	}
	digest := make([]byte, 32)
	if err := insertArtifact("json", 1, digest); err != nil {
		t.Fatalf("insert artifact: %v", err)
	}

	for _, query := range []string{
		"UPDATE report_generations SET generated_by = 'bob'",
		"DELETE FROM report_generations",
		"TRUNCATE report_generations CASCADE",
		"UPDATE report_artifacts SET size_bytes = 2",
		"DELETE FROM report_artifacts",
		"TRUNCATE report_artifacts",
	} {
		t.Run(query, func(t *testing.T) {
			_, err := pool.Exec(t.Context(), query)
			assertPostgresError(t, err, "42501", "")
		})
	}
	t.Run("primary_keys", func(t *testing.T) {
		assertPostgresError(t, insertGeneration(uuid.New(), 1), "23505", "report_generations_pkey")
		assertPostgresError(t, insertArtifact("json", 1, digest), "23505", "report_artifacts_pkey")
	})
	t.Run("check_constraints", func(t *testing.T) {
		assertPostgresError(t, insertGeneration(uuid.New(), 0), "23514", "")
		assertPostgresError(t, insertArtifact("pdf", 1, digest), "23514", "")
		assertPostgresError(t, insertArtifact("markdown", -1, digest), "23514", "")
		assertPostgresError(t, insertArtifact("html", 1, []byte{0}), "23514", "")
	})
	t.Run("rollback_and_reapply", func(t *testing.T) {
		sqlDB := stdlib.OpenDBFromPool(pool)
		t.Cleanup(func() { _ = sqlDB.Close() })
		provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, os.DirFS("../db/migrations"), goose.WithAllowOutofOrder(true))
		if err != nil {
			t.Fatalf("new goose provider: %v", err)
		}
		if _, err := provider.DownTo(t.Context(), 20261205000009); err != nil {
			t.Fatalf("roll back report migration: %v", err)
		}
		for _, table := range []string{"report_generations", "report_artifacts"} {
			var exists bool
			if err := pool.QueryRow(t.Context(), `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists); err != nil {
				t.Fatalf("check rolled back table %s: %v", table, err)
			}
			if exists {
				t.Errorf("table %s still exists after rollback", table)
			}
		}
		if err := db.Migrate(t.Context(), pool); err != nil {
			t.Fatalf("reapply report migration: %v", err)
		}
		if err := insertGeneration(reportID, 1); err != nil {
			t.Fatalf("insert generation after reapplying migration: %v", err)
		}
	})
}

func assertPostgresError(t *testing.T, err error, code, constraint string) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != code || (constraint != "" && pgErr.ConstraintName != constraint) {
		t.Errorf("error = %v, want SQLSTATE %s (constraint %q)", err, code, constraint)
	}
}
