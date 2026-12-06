package authctx_test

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

func newPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	suiteOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		suite, suiteErr = dbtest.NewSuite(ctx)
	})
	if suiteErr != nil {
		t.Fatalf("start dbtest suite: %v", suiteErr)
	}
	pool, _ := suite.NewDB(t)
	return pool
}

func newEnvelope(t *testing.T) *crypto.Envelope {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 19)
	}
	prov, err := crypto.NewStaticKeyProvider(map[string][]byte{"authctx-k1": key}, "authctx-k1")
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	return crypto.NewEnvelope(prov)
}

func seedProject(t *testing.T, pool *pgxpool.Pool, svc *project.Service, meta ...project.Metadata) uuid.UUID {
	t.Helper()
	m := project.Metadata{
		Name:                  "authctx-test",
		StartURL:              "https://shop.example.com/",
		AllowedAPIDomains:     []string{"api.example.com"},
		AllowedInternalCIDRs:  []string{},
		RateLimitRPS:          5,
		MaxConcurrency:        2,
		RequestTimeoutSeconds: 30,
	}
	if len(meta) > 0 {
		m = meta[0]
	}
	var created *project.Project
	err := db.WithTx(context.Background(), pool, func(ctx context.Context, tx pgx.Tx) error {
		var txErr error
		created, txErr = svc.CreateTx(ctx, tx, m, "alice", nil)
		return txErr
	})
	if err != nil {
		t.Fatalf("seed project: %v", err)
	}
	return created.ID
}

func transitionProject(t *testing.T, svc *project.Service, projectID uuid.UUID, states ...project.State) {
	t.Helper()
	for _, to := range states {
		if _, err := svc.Transition(context.Background(), project.TransitionRequest{
			ProjectID: projectID,
			To:        to,
			Actor:     "alice",
		}); err != nil {
			t.Fatalf("transition project to %s: %v", to, err)
		}
	}
}
