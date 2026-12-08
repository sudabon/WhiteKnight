package llm_test

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/db/dbtest"
	"github.com/sudabon/whiteknight/internal/project"
)

var (
	suiteOnce sync.Once
	suite     *dbtest.Suite
	suiteErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if suite != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_ = suite.Close(ctx)
		cancel()
	}
	os.Exit(code)
}

func dbSuite(t *testing.T) *dbtest.Suite {
	t.Helper()
	suiteOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		suite, suiteErr = dbtest.NewSuite(ctx)
	})
	if suiteErr != nil {
		t.Fatalf("start dbtest suite: %v", suiteErr)
	}
	return suite
}

// newPool returns an isolated, migrated database. PostgreSQL starts lazily so
// tests without a database stay fast.
func newPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, _ := dbSuite(t).NewDB(t)
	return pool
}

// seedProject creates a project through the project service and returns its ID.
func seedProject(t *testing.T, pool *pgxpool.Pool) uuid.UUID {
	t.Helper()
	svc := project.NewService(pool)
	var created *project.Project
	err := db.WithTx(context.Background(), pool, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		created, err = svc.CreateTx(ctx, tx, project.Metadata{
			Name:                  "llm-test",
			StartURL:              "https://shop.example.com/",
			AllowedAPIDomains:     []string{"api.example.com"},
			AllowedInternalCIDRs:  []string{},
			RateLimitRPS:          5,
			MaxConcurrency:        2,
			RequestTimeoutSeconds: 30,
		}, "op-1", nil)
		return err
	})
	if err != nil {
		t.Fatalf("seed project: %v", err)
	}
	return created.ID
}

func countUsageRecords(t *testing.T, pool *pgxpool.Pool) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM llm_usage_records`).Scan(&n); err != nil {
		t.Fatalf("count usage records: %v", err)
	}
	return n
}
