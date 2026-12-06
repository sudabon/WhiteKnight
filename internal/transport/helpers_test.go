package transport_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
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
	"github.com/sudabon/whiteknight/internal/transport"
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
		key[i] = byte(i + 11)
	}
	prov, err := crypto.NewStaticKeyProvider(map[string][]byte{"k1": key}, "k1")
	if err != nil {
		t.Fatal(err)
	}
	return crypto.NewEnvelope(prov)
}

type secretSource struct {
	mu      sync.Mutex
	secrets []string
}

func (s *secretSource) Secrets(context.Context, uuid.UUID) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.secrets...), nil
}

func (s *secretSource) set(v ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.secrets = v
}

// fakeResolver answers from a table; each host may return a different answer per call.
type fakeResolver struct {
	mu      sync.Mutex
	answers map[string][][]netip.Addr
	errs    map[string]error
	calls   map[string]int
}

func newResolver() *fakeResolver {
	return &fakeResolver{answers: map[string][][]netip.Addr{}, errs: map[string]error{}, calls: map[string]int{}}
}

// set registers successive answers for host; the last answer repeats.
func (r *fakeResolver) set(host string, answers ...[]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var parsed [][]netip.Addr
	for _, a := range answers {
		var addrs []netip.Addr
		for _, s := range a {
			addrs = append(addrs, netip.MustParseAddr(s))
		}
		parsed = append(parsed, addrs)
	}
	r.answers[host] = parsed
}

func (r *fakeResolver) fail(host string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errs[host] = err
}

func (r *fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.calls[host]
	r.calls[host] = n + 1
	if err, ok := r.errs[host]; ok {
		return nil, err
	}
	answers, ok := r.answers[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return answers[min(n, len(answers)-1)], nil
}

func (r *fakeResolver) totalCalls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	total := 0
	for _, n := range r.calls {
		total += n
	}
	return total
}

// fakeDialer records every dialed address and connects to redirectTo instead.
type fakeDialer struct {
	mu         sync.Mutex
	addrs      []string
	redirectTo string
	failFirst  int
}

func (d *fakeDialer) dial(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.addrs = append(d.addrs, address)
	fail := d.failFirst > 0
	if fail {
		d.failFirst--
	}
	target := d.redirectTo
	d.mu.Unlock()
	if fail {
		return nil, errors.New("simulated connection refused")
	}
	if target == "" {
		return nil, errors.New("fake dialer has no target")
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, target)
}

func (d *fakeDialer) dialed() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.addrs...)
}

// target is a local HTTP server that counts requests and concurrency.
type target struct {
	*httptest.Server
	port        string
	hits        atomic.Int64
	inflight    atomic.Int64
	maxInflight atomic.Int64
	mu          sync.Mutex
	times       []time.Time
	headers     []http.Header
}

func newTarget(t *testing.T, handler http.HandlerFunc) *target {
	t.Helper()
	tg := &target{}
	tg.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tg.hits.Add(1)
		cur := tg.inflight.Add(1)
		defer tg.inflight.Add(-1)
		for {
			prev := tg.maxInflight.Load()
			if cur <= prev || tg.maxInflight.CompareAndSwap(prev, cur) {
				break
			}
		}
		tg.mu.Lock()
		tg.times = append(tg.times, time.Now())
		tg.headers = append(tg.headers, r.Header.Clone())
		tg.mu.Unlock()
		if handler != nil {
			handler(w, r)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(tg.Close)
	u, err := url.Parse(tg.URL)
	if err != nil {
		t.Fatal(err)
	}
	tg.port = u.Port()
	return tg
}

func (tg *target) url(host, path string) string {
	return fmt.Sprintf("http://%s:%s%s", host, tg.port, path)
}

func (tg *target) receivedHeaders() []http.Header {
	tg.mu.Lock()
	defer tg.mu.Unlock()
	return append([]http.Header(nil), tg.headers...)
}

type gateConfig struct {
	domains     []string
	cidrs       []string
	rps         float64
	concurrency int
	timeout     int
	options     *transport.Options
	db          audit.DBTX
	gateOpts    []transport.GateOption
}

type gateFixture struct {
	pool      *pgxpool.Pool
	store     *audit.Store
	recorder  *audit.Recorder
	secrets   *secretSource
	projects  *project.Service
	resolver  *fakeResolver
	gate      *transport.Gate
	projectID uuid.UUID
}

func newGateFixture(t *testing.T, cfg gateConfig) *gateFixture {
	t.Helper()
	if cfg.domains == nil {
		cfg.domains = []string{"api.example.com"}
	}
	if cfg.cidrs == nil {
		cfg.cidrs = []string{"127.0.0.1/32"}
	}
	if cfg.rps == 0 {
		cfg.rps = 50
	}
	if cfg.concurrency == 0 {
		cfg.concurrency = 8
	}
	if cfg.timeout == 0 {
		cfg.timeout = 10
	}
	pool := newPool(t)
	store := audit.NewStore(newEnvelope(t))
	secrets := &secretSource{}
	opts := transport.DefaultOptions()
	if cfg.options != nil {
		opts = *cfg.options
	}
	rec := audit.NewRecorder(store, mask.New(secrets), audit.WithMaxBodyBytes(opts.MaxBodyBytes))
	f := &gateFixture{
		pool:     pool,
		store:    store,
		recorder: rec,
		secrets:  secrets,
		projects: project.NewService(pool),
		resolver: newResolver(),
	}
	f.resolver.set("api.example.com", []string{"127.0.0.1"})
	f.projectID = f.seedProject(t, cfg.domains, cfg.cidrs, cfg.rps, cfg.concurrency, cfg.timeout)
	var dbtx audit.DBTX = pool
	if cfg.db != nil {
		dbtx = cfg.db
	}
	gateOpts := append([]transport.GateOption{transport.WithResolver(f.resolver), transport.WithOptions(opts)}, cfg.gateOpts...)
	f.gate = transport.NewGate(f.projects, rec, dbtx, gateOpts...)
	t.Cleanup(f.gate.CloseIdleConnections)
	return f
}

func (f *gateFixture) seedProject(t *testing.T, domains, cidrs []string, rps float64, concurrency, timeout int) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	err := db.WithTx(context.Background(), f.pool, func(ctx context.Context, tx pgx.Tx) error {
		p, err := f.projects.CreateTx(ctx, tx, project.Metadata{
			Name:                  "gate-test",
			StartURL:              "https://shop.example.com/",
			AllowedAPIDomains:     domains,
			AllowedInternalCIDRs:  cidrs,
			RateLimitRPS:          rps,
			MaxConcurrency:        concurrency,
			RequestTimeoutSeconds: timeout,
		}, "op-1", nil)
		if err != nil {
			return err
		}
		id = p.ID
		return nil
	})
	if err != nil {
		t.Fatalf("seed project: %v", err)
	}
	return id
}

func (f *gateFixture) sender(t *testing.T) transport.Sender {
	t.Helper()
	s, err := f.gate.ForProject(context.Background(), f.projectID)
	if err != nil {
		t.Fatalf("ForProject: %v", err)
	}
	return s
}

func get(t *testing.T, rawURL string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

type event struct {
	audit.StoredEvent
	summary map[string]any
	detail  map[string]any
}

func (f *gateFixture) events(t *testing.T, types ...audit.EventType) []event {
	t.Helper()
	stored, err := f.store.List(context.Background(), f.pool, audit.ListFilter{ProjectID: f.projectID, Types: types, Limit: 1000})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	out := make([]event, 0, len(stored))
	for _, ev := range stored {
		e := event{StoredEvent: ev}
		if err := json.Unmarshal(ev.Summary, &e.summary); err != nil {
			t.Fatal(err)
		}
		if ev.Detail != nil {
			if err := json.Unmarshal(ev.Detail, &e.detail); err != nil {
				t.Fatal(err)
			}
		}
		out = append(out, e)
	}
	return out
}

// failingDB fails every statement, simulating an audit store outage.
type failingDB struct{}

func (failingDB) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, errors.New("simulated outage")
}

func (failingDB) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errors.New("simulated outage")
}

func (failingDB) QueryRow(context.Context, string, ...any) pgx.Row { return errRow{} }

type errRow struct{}

func (errRow) Scan(...any) error { return errors.New("simulated outage") }

func closeBody(resp *http.Response) {
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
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
