package transport_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/transport"
)

func TestGate_RecordsDecisionAndExchange(t *testing.T) {
	tg := newTarget(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"o-1"}`))
	})
	f := newGateFixture(t, gateConfig{})

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, tg.url("api.example.com", "/orders"), strings.NewReader(`{"item":"book"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := f.sender(t).Do(context.Background(), req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer closeBody(resp)
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated || string(body) != `{"id":"o-1"}` {
		t.Fatalf("response = %d %s", resp.StatusCode, body)
	}

	decisions := f.events(t, audit.TypeScopeDecision)
	exchanges := f.events(t, audit.TypeHTTPExchange)
	if len(decisions) != 1 || len(exchanges) != 1 {
		t.Fatalf("decisions=%d exchanges=%d", len(decisions), len(exchanges))
	}
	d, ex := decisions[0], exchanges[0]
	if d.summary["decision"] != "allowed" || d.summary["host"] != "api.example.com" || d.summary["hop"] != float64(1) {
		t.Fatalf("decision summary = %v", d.summary)
	}
	if d.detail["matched_entry"] != "api.example.com" {
		t.Fatalf("decision detail = %v", d.detail)
	}
	if got := as[[]any](t, d.detail["pinned_ips"]); len(got) != 1 || got[0] != "127.0.0.1" {
		t.Fatalf("pinned ips = %v", got)
	}
	if got := as[[]any](t, d.detail["matched_internal_cidrs"]); len(got) != 1 || as[map[string]any](t, got[0])["cidr"] != "127.0.0.1/32" {
		t.Fatalf("matched cidrs = %v", got)
	}
	if ex.summary["scope_decision_id"] != d.ID.String() {
		t.Fatalf("exchange references %v, want %s", ex.summary["scope_decision_id"], d.ID)
	}
	if ex.summary["status"] != float64(201) || ex.summary["method"] != "POST" || ex.summary["attempt"] != float64(1) {
		t.Fatalf("exchange summary = %v", ex.summary)
	}
	req0 := as[map[string]any](t, ex.detail["request"])
	if req0["body"] != `{"item":"book"}` {
		t.Fatalf("request detail = %v", req0)
	}
	if id, ok := transport.ExchangeID(resp); !ok || id != ex.ID {
		t.Fatalf("ExchangeID = %v %v, want %v", id, ok, ex.ID)
	}
	if transport.BodyTruncated(resp) {
		t.Fatal("BodyTruncated = true")
	}
	if transport.Timing(resp) <= 0 {
		t.Fatal("Timing not set")
	}
}

func TestGate_OtherProjectAllowlistNotUsed(t *testing.T) {
	tg := newTarget(t, nil)
	f := newGateFixture(t, gateConfig{})
	// Project Q allows other.example.net; P (the fixture project) does not.
	q := f.seedProject(t, []string{"other.example.net"}, []string{"127.0.0.1/32"}, 50, 4, 10)
	f.resolver.set("other.example.net", []string{"127.0.0.1"})
	if _, err := f.gate.ForProject(context.Background(), q); err != nil {
		t.Fatal(err)
	}

	resp, err := f.sender(t).Do(context.Background(), get(t, tg.url("other.example.net", "/")))
	closeBody(resp)
	if !errors.Is(err, transport.ErrOutOfScope) {
		t.Fatalf("error = %v, want ErrOutOfScope", err)
	}
	if tg.hits.Load() != 0 {
		t.Fatalf("target received %d requests", tg.hits.Load())
	}
}

func TestGate_MixedResolutionDenied(t *testing.T) {
	dialer := &fakeDialer{}
	f := newGateFixture(t, gateConfig{cidrs: []string{}, gateOpts: nil})
	f.gate = transport.NewGate(f.projects, f.recorder, f.pool, transport.WithResolver(f.resolver), transport.WithDialFunc(dialer.dial))
	f.resolver.set("api.example.com", []string{"203.0.113.10", "127.0.0.1"})

	resp, err := f.sender(t).Do(context.Background(), get(t, "https://api.example.com/orders/1"))
	closeBody(resp)
	var se *transport.ScopeError
	if !errors.As(err, &se) || se.Reason != transport.ReasonInternalAddressBlocked {
		t.Fatalf("error = %v, want internal_address_blocked", err)
	}
	if n := len(dialer.dialed()); n != 0 {
		t.Fatalf("dialer called %d times", n)
	}
	decisions := f.events(t, audit.TypeScopeDecision)
	if len(decisions) != 1 || decisions[0].summary["reason"] != "internal_address_blocked" {
		t.Fatalf("decisions = %+v", decisions)
	}
	resolved := as[[]any](t, decisions[0].detail["resolved_ips"])
	if len(resolved) != 2 || resolved[0] != "203.0.113.10" || resolved[1] != "127.0.0.1" {
		t.Fatalf("resolved ips = %v", resolved)
	}
	if n := len(f.events(t, audit.TypeHTTPExchange)); n != 0 {
		t.Fatalf("exchanges = %d", n)
	}
}

func TestGate_DNSRebindingPinsCheckedIP(t *testing.T) {
	tg := newTarget(t, nil)
	dialer := &fakeDialer{redirectTo: tg.Listener.Addr().String()}
	f := newGateFixture(t, gateConfig{cidrs: []string{}})
	f.gate = transport.NewGate(f.projects, f.recorder, f.pool, transport.WithResolver(f.resolver), transport.WithDialFunc(dialer.dial))
	f.resolver.set("api.example.com", []string{"203.0.113.10"}, []string{"127.0.0.1"})

	resp, err := f.sender(t).Do(context.Background(), get(t, tg.url("api.example.com", "/")))
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	closeBody(resp)
	for _, addr := range dialer.dialed() {
		if addr != "203.0.113.10:"+tg.port {
			t.Fatalf("dialed %s, want only the checked address", addr)
		}
	}
	if len(dialer.dialed()) == 0 {
		t.Fatal("no dial happened")
	}
	if n := f.resolver.totalCalls(); n != 1 {
		t.Fatalf("resolver calls = %d, want 1", n)
	}
	if hdr := tg.receivedHeaders(); len(hdr) != 1 {
		t.Fatalf("target hits = %d", len(hdr))
	}
}

func TestGate_HostHeaderAndPinnedDial(t *testing.T) {
	var gotHost string
	tg := newTarget(t, func(_ http.ResponseWriter, r *http.Request) { gotHost = r.Host })
	f := newGateFixture(t, gateConfig{})

	req := get(t, tg.url("API.Example.com.", "/"))
	req.Host = "evil.example.org"
	resp, err := f.sender(t).Do(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	closeBody(resp)
	if gotHost != "api.example.com:"+tg.port {
		t.Fatalf("Host header = %q, want the checked host", gotHost)
	}
}

func TestGate_ResolutionFailure(t *testing.T) {
	tg := newTarget(t, nil)
	f := newGateFixture(t, gateConfig{domains: []string{"*.example.com"}})

	resp, err := f.sender(t).Do(context.Background(), get(t, tg.url("missing.example.com", "/")))
	closeBody(resp)
	if !errors.Is(err, transport.ErrResolution) {
		t.Fatalf("error = %v, want ErrResolution", err)
	}
	if errors.Is(err, transport.ErrOutOfScope) {
		t.Fatal("resolution error must be distinguishable from out of scope")
	}
	decisions := f.events(t, audit.TypeScopeDecision)
	if len(decisions) != 1 || decisions[0].summary["decision"] != "denied" || decisions[0].summary["reason"] != "resolution_failed" {
		t.Fatalf("decisions = %+v", decisions)
	}
	if tg.hits.Load() != 0 {
		t.Fatal("target was reached")
	}
}

func TestGate_IgnoresProxyEnv(t *testing.T) {
	var proxyHits atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(k, proxy.URL)
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	tg := newTarget(t, nil)
	f := newGateFixture(t, gateConfig{})
	resp, err := f.sender(t).Do(context.Background(), get(t, tg.url("api.example.com", "/")))
	if err != nil {
		t.Fatal(err)
	}
	closeBody(resp)
	if resp.StatusCode != http.StatusOK || tg.hits.Load() != 1 {
		t.Fatalf("status=%d target hits=%d", resp.StatusCode, tg.hits.Load())
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("proxy received %d requests", proxyHits.Load())
	}
}

func TestGate_AuditFailureBlocksSend(t *testing.T) {
	tg := newTarget(t, nil)
	f := newGateFixture(t, gateConfig{db: failingDB{}})

	resp, err := f.sender(t).Do(context.Background(), get(t, tg.url("api.example.com", "/")))
	closeBody(resp)
	if !errors.Is(err, audit.ErrRecordFailed) || resp != nil {
		t.Fatalf("Do = %v, %v; want ErrRecordFailed", resp, err)
	}
	if tg.hits.Load() != 0 {
		t.Fatalf("target received %d requests", tg.hits.Load())
	}
}

// exchangeFailingDB lets scope decisions through and fails http_exchange inserts.
type exchangeFailingDB struct{ audit.DBTX }

func (d exchangeFailingDB) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if len(args) > 2 && args[2] == string(audit.TypeHTTPExchange) {
		return pgconn.CommandTag{}, errors.New("simulated outage")
	}
	return d.DBTX.Exec(ctx, sql, args...)
}

func TestGate_ExchangeRecordFailureReturnsNoResponse(t *testing.T) {
	tg := newTarget(t, nil)
	f := newGateFixture(t, gateConfig{})
	f.gate = transport.NewGate(f.projects, f.recorder, exchangeFailingDB{f.pool}, transport.WithResolver(f.resolver))

	resp, err := f.sender(t).Do(context.Background(), get(t, tg.url("api.example.com", "/")))
	closeBody(resp)
	if !errors.Is(err, audit.ErrRecordFailed) || resp != nil {
		t.Fatalf("Do = %v, %v; want ErrRecordFailed and no response", resp, err)
	}
}

func TestGate_BodyTruncation(t *testing.T) {
	tg := newTarget(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("x"), 2048))
	})
	opts := transport.DefaultOptions()
	opts.MaxBodyBytes = 1024
	f := newGateFixture(t, gateConfig{options: &opts})

	resp, err := f.sender(t).Do(context.Background(), get(t, tg.url("api.example.com", "/big")))
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(resp)
	body, _ := io.ReadAll(resp.Body)
	if len(body) != 1024 || !transport.BodyTruncated(resp) {
		t.Fatalf("body len=%d truncated=%v", len(body), transport.BodyTruncated(resp))
	}
	ex := f.events(t, audit.TypeHTTPExchange)[0]
	r := as[map[string]any](t, ex.detail["response"])
	if body := as[string](t, r["body"]); r["body_truncated"] != true || len(body) != 1024 {
		t.Fatalf("recorded body truncated=%v len=%d", r["body_truncated"], len(body))
	}
}

func TestGate_CompressedBodyMasked(t *testing.T) {
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	_, _ = zw.Write([]byte(`{"token":"tok-userA-001","ok":true}`))
	_ = zw.Close()
	tg := newTarget(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(compressed.Bytes())
	})
	f := newGateFixture(t, gateConfig{})
	f.secrets.set("tok-userA-001")

	req := get(t, tg.url("api.example.com", "/"))
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := f.sender(t).Do(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBody(resp)
	raw, _ := io.ReadAll(resp.Body)
	if !bytes.Equal(raw, compressed.Bytes()) {
		t.Fatal("caller did not receive the bytes as sent by the target")
	}
	ex := f.events(t, audit.TypeHTTPExchange)[0]
	r := as[map[string]any](t, ex.detail["response"])
	if r["body"] != `{"token":"****","ok":true}` || r["content_decoded"] != "gzip" {
		t.Fatalf("recorded response = %v", r)
	}
	if strings.Contains(string(ex.Detail), "tok-userA-001") {
		t.Fatal("secret recorded")
	}
}

func TestGate_RateLimit(t *testing.T) {
	tg := newTarget(t, nil)
	f := newGateFixture(t, gateConfig{rps: 2, concurrency: 5})
	s := f.sender(t)

	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			resp, err := s.Do(context.Background(), get(t, tg.url("api.example.com", "/")))
			closeBody(resp)
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	tg.mu.Lock()
	defer tg.mu.Unlock()
	if len(tg.times) != 5 {
		t.Fatalf("received %d", len(tg.times))
	}
	first, last := tg.times[0], tg.times[0]
	for _, ts := range tg.times {
		if ts.Before(first) {
			first = ts
		}
		if ts.After(last) {
			last = ts
		}
	}
	if spread := last.Sub(first); spread < 1900*time.Millisecond {
		t.Fatalf("first-to-last spread = %v, want >= 1.9s", spread)
	}
}

func TestGate_MaxConcurrency(t *testing.T) {
	tg := newTarget(t, func(http.ResponseWriter, *http.Request) { time.Sleep(200 * time.Millisecond) })
	f := newGateFixture(t, gateConfig{concurrency: 1})
	s := f.sender(t)

	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			resp, err := s.Do(context.Background(), get(t, tg.url("api.example.com", "/")))
			closeBody(resp)
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if tg.hits.Load() != 3 || tg.maxInflight.Load() != 1 {
		t.Fatalf("hits=%d maxInflight=%d", tg.hits.Load(), tg.maxInflight.Load())
	}
}

func TestGate_LimitsSharedAcrossSenders(t *testing.T) {
	tg := newTarget(t, func(http.ResponseWriter, *http.Request) { time.Sleep(100 * time.Millisecond) })
	f := newGateFixture(t, gateConfig{concurrency: 1})
	senders := []transport.Sender{f.sender(t), f.sender(t)}

	var wg sync.WaitGroup
	for i := range 4 {
		wg.Go(func() {
			resp, err := senders[i%2].Do(context.Background(), get(t, tg.url("api.example.com", "/")))
			closeBody(resp)
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if tg.hits.Load() != 4 || tg.maxInflight.Load() != 1 {
		t.Fatalf("hits=%d maxInflight=%d", tg.hits.Load(), tg.maxInflight.Load())
	}
}

func TestGate_Timeout(t *testing.T) {
	tg := newTarget(t, func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(3 * time.Second):
		case <-r.Context().Done():
		}
	})
	f := newGateFixture(t, gateConfig{timeout: 1})

	start := time.Now()
	resp, err := f.sender(t).Do(context.Background(), get(t, tg.url("api.example.com", "/slow")))
	elapsed := time.Since(start)
	closeBody(resp)
	if !errors.Is(err, transport.ErrTimeout) {
		t.Fatalf("error = %v, want ErrTimeout", err)
	}
	if elapsed < 900*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("elapsed = %v, want about 1s", elapsed)
	}
	exchanges := f.events(t, audit.TypeHTTPExchange)
	if len(exchanges) != 1 {
		t.Fatalf("exchanges = %d, want 1 (no retry)", len(exchanges))
	}
	if exchanges[0].summary["error"] != "timeout" || exchanges[0].summary["status"] != nil {
		t.Fatalf("exchange summary = %v", exchanges[0].summary)
	}
	if tg.hits.Load() != 1 {
		t.Fatalf("target hits = %d", tg.hits.Load())
	}
}

func TestGate_CancelWhileQueuedNotSent(t *testing.T) {
	release := make(chan struct{})
	tg := newTarget(t, func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	f := newGateFixture(t, gateConfig{concurrency: 1})
	s := f.sender(t)

	firstDone := make(chan error, 1)
	go func() {
		resp, err := s.Do(context.Background(), get(t, tg.url("api.example.com", "/first")))
		closeBody(resp)
		firstDone <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for tg.hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	resp, err := s.Do(ctx, get(t, tg.url("api.example.com", "/second")))
	closeBody(resp)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("queued request error = %v, want context.Canceled", err)
	}
	close(release)
	if err := <-firstDone; err != nil {
		t.Fatalf("first request: %v", err)
	}
	if tg.hits.Load() != 1 {
		t.Fatalf("target hits = %d, want 1", tg.hits.Load())
	}
}

func TestGate_DialFailureRecordsConnectionError(t *testing.T) {
	f := newGateFixture(t, gateConfig{})
	// Nothing listens on port 1 of the loopback address.
	resp, err := f.sender(t).Do(transport.WithNoRetry(context.Background()), get(t, "http://api.example.com:1/"))
	closeBody(resp)
	if err == nil || errors.Is(err, transport.ErrOutOfScope) {
		t.Fatalf("error = %v, want connection error", err)
	}
	exchanges := f.events(t, audit.TypeHTTPExchange)
	if len(exchanges) != 1 || exchanges[0].summary["error"] != "connection_error" {
		t.Fatalf("exchanges = %+v", exchanges)
	}
}
