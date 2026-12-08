package audit_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/crypto"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/db/dbtest"
	"github.com/sudabon/whiteknight/internal/mask"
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

// newPool returns an isolated, migrated database. The PostgreSQL suite starts
// lazily so tests that do not need a database stay fast.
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
		key[i] = byte(i + 7)
	}
	prov, err := crypto.NewStaticKeyProvider(map[string][]byte{"audit-k1": key}, "audit-k1")
	if err != nil {
		t.Fatalf("NewStaticKeyProvider: %v", err)
	}
	return crypto.NewEnvelope(prov)
}

// secretSource is a mutable SecretSource for tests.
type secretSource struct {
	mu      sync.Mutex
	secrets []string
	err     error
}

func (s *secretSource) Secrets(context.Context, uuid.UUID) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.secrets...), s.err
}

func (s *secretSource) set(secrets ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.secrets = secrets
}

type fixture struct {
	pool     *pgxpool.Pool
	store    *audit.Store
	recorder *audit.Recorder
	secrets  *secretSource
	projects *project.Service
}

func newFixture(t *testing.T, opts ...audit.RecorderOption) *fixture {
	t.Helper()
	pool := newPool(t)
	store := audit.NewStore(newEnvelope(t))
	secrets := &secretSource{}
	rec := audit.NewRecorder(store, mask.New(secrets), opts...)
	return &fixture{
		pool:     pool,
		store:    store,
		recorder: rec,
		secrets:  secrets,
		projects: project.NewService(pool),
	}
}

func (f *fixture) seedProject(t *testing.T) uuid.UUID {
	t.Helper()
	var created *project.Project
	err := db.WithTx(context.Background(), f.pool, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		created, err = f.projects.CreateTx(ctx, tx, project.Metadata{
			Name:                  "audit-test",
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

func (f *fixture) list(t *testing.T, projectID uuid.UUID, types ...audit.EventType) []audit.StoredEvent {
	t.Helper()
	events, err := f.store.List(context.Background(), f.pool, audit.ListFilter{ProjectID: projectID, Types: types, Limit: 1000})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	return events
}

func decodeJSON(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode json %s: %v", raw, err)
	}
	return out
}

func (f *fixture) countEvents(t *testing.T) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_events`).Scan(&n); err != nil {
		t.Fatalf("count events: %v", err)
	}
	return n
}

// failingDB fails every statement, simulating an audit store outage.
type failingDB struct{}

func (failingDB) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, fmt.Errorf("simulated outage")
}

func (failingDB) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, fmt.Errorf("simulated outage")
}

func (failingDB) QueryRow(context.Context, string, ...any) pgx.Row {
	return errRow{}
}

type errRow struct{}

func (errRow) Scan(...any) error { return fmt.Errorf("simulated outage") }

func exchangeInput(projectID uuid.UUID) audit.ExchangeInput {
	return audit.ExchangeInput{
		ProjectID:       projectID,
		Actor:           audit.System(),
		ScopeDecisionID: uuid.New(),
		Hop:             1,
		Attempt:         1,
		Duration:        15 * time.Millisecond,
		Request: audit.ExchangeRequest{
			Method: "POST",
			URL:    "https://api.example.com/orders?page=1",
			Header: map[string][]string{"Content-Type": {"application/json"}},
			Body:   []byte(`{"item":"book"}`),
		},
		Response: &audit.ExchangeResponse{
			Status: 201,
			Header: map[string][]string{"Content-Type": {"application/json"}},
			Body:   []byte(`{"id":"o-1"}`),
		},
	}
}

// as asserts v's dynamic type, failing the test instead of panicking.
func as[T any](t *testing.T, v any) T {
	t.Helper()
	x, ok := v.(T)
	if !ok {
		t.Fatalf("value %#v has type %T, want %T", v, v, x)
	}
	return x
}
