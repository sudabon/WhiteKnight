package static_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/db/dbtest"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/static"
)

func TestResultsRepository(t *testing.T) {
	ctx := t.Context()
	suite, err := dbtest.NewSuite(ctx)
	if err != nil {
		t.Fatalf("start dbtest suite: %v", err)
	}
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = suite.Close(cctx)
	})

	pool, _ := suite.NewDB(t)
	repo := static.NewRepository(pool)

	seedProject := func(state string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		_, err := pool.Exec(ctx, `INSERT INTO projects (
			id, name, start_url, allowed_api_domains, rate_limit_rps, max_concurrency, request_timeout_seconds,
			state, created_by, created_at, updated_at, state_changed_at
		) VALUES ($1, 'proj', 'https://api.example.test', '{}', 1, 1, 1, $2, 'tester', now(), now(), now())`, id, state)
		if err != nil {
			t.Fatalf("seed project: %v", err)
		}
		return id
	}

	makeSampleResults := func(projID uuid.UUID) *static.Results {
		return &static.Results{
			Model: &model.CanonicalModel{
				SpecVersion: "3.0.3",
				Endpoints: []model.Endpoint{
					{
						ID:           "GET /orders/{id}",
						Method:       "GET",
						PathTemplate: "/orders/{id}",
						Handler:      &model.SourceLocation{File: "main.go", Line: 42},
					},
				},
				AuthSchemes: []model.AuthScheme{},
				Objects:     []model.ObjectType{},
				DataFlows: []model.DataFlow{
					{
						ID:         "0123456789abcdef",
						Class:      model.ClassBOLA,
						RuleID:     "rule-bola-1",
						EndpointID: "GET /orders/{id}",
						Sink:       model.SourceLocation{File: "main.go", Line: 50, EndLine: 50},
						Source:     model.DataFlowSource{Kind: model.SourceKindPath, Name: "id"},
					},
				},
				Servers:  []model.Server{},
				Schemas:  map[string]*model.Schema{},
				Warnings: []model.Warning{},
			},
			Run: static.AnalysisRun{
				ID:            uuid.New(),
				ProjectID:     projID,
				ToolVersion:   "1.99.0",
				RulesDigest:   "sha256:abc",
				ScannedFiles:  3,
				ExcludedFiles: 1,
				FindingsCount: 1,
				Duration:      250 * time.Millisecond,
				Status:        static.RunStatusSucceeded,
			},
			Routes: []static.Route{
				{
					Framework:      "echo",
					Method:         "GET",
					RawPath:        "/orders/:id",
					NormalizedPath: "/orders/{}",
					RegFile:        "main.go",
					RegLine:        15,
					HandlerFile:    "main.go",
					HandlerLine:    42,
					HandlerEndLine: 60,
					EndpointID:     "GET /orders/{id}",
					MatchKind:      static.MatchKindExact,
					ParamMap:       map[string]string{"id": "id"},
				},
			},
			Warnings: []static.Warning{
				{
					Code:    static.WarnRouteNotInOpenAPI,
					Message: "extra route",
					File:    "main.go",
					Line:    12,
				},
			},
		}
	}

	t.Run("save_and_load_investigating", func(t *testing.T) {
		projID := seedProject("investigating")
		want := makeSampleResults(projID)
		saved, err := repo.SaveResults(ctx, projID, want)
		if err != nil || !saved {
			t.Fatalf("SaveResults = (%t, %v), want (true, nil)", saved, err)
		}
		got, err := repo.Results(ctx, projID)
		if err != nil {
			t.Fatalf("Results: %v", err)
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("Results mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("cancelled_project_writes_nothing", func(t *testing.T) {
		projID := seedProject("cancelled")
		res := makeSampleResults(projID)
		saved, err := repo.SaveResults(ctx, projID, res)
		if err != nil || saved {
			t.Fatalf("SaveResults on cancelled = (%t, %v), want (false, nil)", saved, err)
		}
		if _, err := repo.Results(ctx, projID); !errors.Is(err, static.ErrNotFound) {
			t.Fatalf("Results on cancelled = %v, want ErrNotFound", err)
		}
		for _, tbl := range []string{"investigation_models", "static_analysis_runs", "static_routes", "investigation_warnings"} {
			assertRowCount(t, pool, tbl, projID, 0)
		}
	})
}

func assertRowCount(t *testing.T, pool *pgxpool.Pool, table string, projectID uuid.UUID, want int) {
	t.Helper()
	var n int
	if err := pool.QueryRow(t.Context(), "SELECT count(*) FROM "+table+" WHERE project_id = $1", projectID).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	if n != want {
		t.Errorf("table %s count = %d, want %d", table, n, want)
	}
}
