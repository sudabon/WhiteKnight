package intake

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/sudabon/whiteknight/internal/db/dbtest"
)

func intakeTestDB(t *testing.T) *pgxpool.Pool {
	t.Helper()
	suite, err := dbtest.NewSuite(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := suite.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	pool, _ := suite.NewDB(t)
	return pool
}

func TestMigrationProjectSources(t *testing.T) {
	ctx := t.Context()
	pool := intakeTestDB(t)
	id := uuid.New()
	insertTestProject(t, pool, id)
	const insert = `INSERT INTO project_sources (
		project_id, source_blob_key, openapi_blob_key, source_sha256, openapi_sha256, source_size_bytes,
		openapi_size_bytes, source_file_count, source_extracted_bytes, openapi_format, openapi_version
	) VALUES ($1, 'source', 'openapi', $2, $3, 10, 10, 1, 10, $4, '3.0.3')`
	digest := make([]byte, 32)
	for _, tc := range []struct {
		name   string
		source []byte
		api    []byte
		format string
	}{
		{"format", digest, digest, "xml"},
		{"source SHA-256", digest[:31], digest, "yaml"},
		{"OpenAPI SHA-256", digest, digest[:31], "json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := pool.Exec(ctx, insert, id, tc.source, tc.api, tc.format)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
				t.Fatalf("want CHECK violation, got %v", err)
			}
		})
	}
	if _, err := pool.Exec(ctx, insert, id, digest, digest, "yaml"); err != nil {
		t.Fatal(err)
	}
	var createdAt time.Time
	if err := pool.QueryRow(ctx, `SELECT created_at FROM project_sources WHERE project_id = $1`, id).Scan(&createdAt); err != nil || createdAt.IsZero() {
		t.Fatalf("created_at = %v, %v", createdAt, err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM projects WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM project_sources`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("project_sources count after project deletion = %d, %v", count, err)
	}

	sqlDB := stdlib.OpenDBFromPool(pool)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, os.DirFS("../db/migrations"))
	if err != nil {
		t.Fatal(err)
	}
	// Roll back to just before project_sources so later migrations do not change what is tested.
	if _, err := provider.DownTo(ctx, 20261205000002); err != nil {
		t.Fatal(err)
	}
	var exists bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('project_sources') IS NOT NULL`).Scan(&exists); err != nil || exists {
		t.Fatalf("project_sources after down exists = %t, %v", exists, err)
	}
}

func insertTestProject(t *testing.T, pool *pgxpool.Pool, id uuid.UUID) {
	t.Helper()
	_, err := pool.Exec(t.Context(), `INSERT INTO projects (
		id, name, start_url, allowed_api_domains, rate_limit_rps, max_concurrency, request_timeout_seconds,
		state, created_by, created_at, updated_at, state_changed_at
	) VALUES ($1, 'test', 'https://api.example.test', '{}', 1, 1, 1, 'created', 'tester', now(), now(), now())`, id)
	if err != nil {
		t.Fatal(err)
	}
}
