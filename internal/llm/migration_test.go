package llm_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sudabon/whiteknight/internal/db"
)

func TestMigration_LLMUsageRecords(t *testing.T) {
	ctx := context.Background()
	pool, _ := dbSuite(t).NewEmptyDB(t)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatalf("apply embedded migrations: %v", err)
	}
	projectID := seedProject(t, pool)

	const insert = `
		INSERT INTO llm_usage_records (
			project_id, stage, purpose, model, response_model,
			input_tokens, output_tokens, token_source, duration_ms, outcome, http_status
		) VALUES ($1, $2, 'normalize.auth_inference', 'local-model', NULL, $3, $4, $5, 10, $6, 200)`

	type row struct {
		projectID       uuid.UUID
		stage           string
		input, output   int64
		source, outcome string
	}
	valid := row{projectID, "investigating", 120, 30, "reported", "success"}
	if _, err := pool.Exec(ctx, insert, valid.projectID, valid.stage, valid.input, valid.output, valid.source, valid.outcome); err != nil {
		t.Fatalf("insert valid row: %v", err)
	}
	var createdAtSet bool
	if err := pool.QueryRow(ctx, `SELECT created_at IS NOT NULL FROM llm_usage_records`).Scan(&createdAtSet); err != nil || !createdAtSet {
		t.Fatalf("created_at default not applied: %v", err)
	}

	cases := []struct {
		name     string
		row      row
		wantCode string
	}{
		{"undefined stage", row{projectID, "planning", 1, 1, "reported", "success"}, "23514"},
		{"negative input tokens", row{projectID, "verifying", -1, 1, "reported", "success"}, "23514"},
		{"negative output tokens", row{projectID, "verifying", 1, -1, "reported", "success"}, "23514"},
		{"undefined outcome", row{projectID, "reporting", 1, 1, "reported", "failed"}, "23514"},
		{"undefined token source", row{projectID, "reporting", 1, 1, "guessed", "success"}, "23514"},
		{"unknown project", row{uuid.New(), "reporting", 1, 1, "reported", "success"}, "23503"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := pool.Exec(ctx, insert, tc.row.projectID, tc.row.stage, tc.row.input, tc.row.output, tc.row.source, tc.row.outcome)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != tc.wantCode {
				t.Fatalf("insert error = %v, want SQLSTATE %s", err, tc.wantCode)
			}
		})
	}

	var indexDef string
	if err := pool.QueryRow(ctx, `SELECT indexdef FROM pg_indexes WHERE indexname = 'idx_llm_usage_records_project_stage'`).Scan(&indexDef); err != nil {
		t.Fatalf("index missing: %v", err)
	}
	if !strings.Contains(indexDef, "(project_id, stage)") {
		t.Errorf("index definition = %q", indexDef)
	}
	if n := countUsageRecords(t, pool); n != 1 {
		t.Errorf("rows = %d, want only the valid row", n)
	}
}
