package verify_test

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/crypto"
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

func getSuite(t *testing.T) *dbtest.Suite {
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

func newPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, _ := getSuite(t).NewDB(t)
	return pool
}

func newEmptyPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, _ := getSuite(t).NewEmptyDB(t)
	return pool
}

func newTestEnvelope(t *testing.T) *crypto.Envelope {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	kp, err := crypto.NewStaticKeyProvider(map[string][]byte{"k1": key}, "k1")
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	return crypto.NewEnvelope(kp)
}

func seedProject(t *testing.T, pool *pgxpool.Pool, svc *project.Service, meta ...project.Metadata) uuid.UUID {
	t.Helper()
	m := project.Metadata{
		Name:                  "verify-test",
		StartURL:              "https://api.example.com/",
		AllowedAPIDomains:     []string{"api.example.com"},
		AllowedInternalCIDRs:  []string{},
		RateLimitRPS:          50,
		MaxConcurrency:        4,
		RequestTimeoutSeconds: 10,
	}
	if len(meta) > 0 {
		m = meta[0]
	}
	var created *project.Project
	err := db.WithTx(context.Background(), pool, func(ctx context.Context, tx pgx.Tx) error {
		var txErr error
		created, txErr = svc.CreateTx(ctx, tx, m, "op-1", nil)
		return txErr
	})
	if err != nil {
		t.Fatalf("seed project: %v", err)
	}
	return created.ID
}

func seedCandidate(t *testing.T, pool *pgxpool.Pool, projectID uuid.UUID, id, class, endpointID string) {
	t.Helper()
	_, err := pool.Exec(context.Background(), `
		INSERT INTO candidates (
			project_id, id, class, endpoint_id, source_file, source_line,
			discriminator, rationale, tentative_severity, rule_ids
		) VALUES ($1, $2, $3, $4, 'src/app.go', 10, '', 'test rationale', 'medium', '{}')`,
		projectID, id, class, endpointID,
	)
	if err != nil {
		t.Fatalf("seed candidate %s: %v", id, err)
	}
}
