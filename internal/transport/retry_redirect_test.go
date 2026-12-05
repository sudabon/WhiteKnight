package transport_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/transport"
)

func attempts(t *testing.T, evs []event) []float64 {
	t.Helper()
	out := make([]float64, 0, len(evs))
	for _, e := range evs {
		out = append(out, as[float64](t, e.summary["attempt"]))
	}
	return out
}

func TestGate_Retry(t *testing.T) {
	t.Run("get_503_then_200", func(t *testing.T) {
		var n atomic.Int64
		tg := newTarget(t, func(w http.ResponseWriter, _ *http.Request) {
			if n.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte("ok"))
		})
		f := newGateFixture(t, gateConfig{})
		resp, err := f.sender(t).Do(context.Background(), get(t, tg.url("api.example.com", "/")))
		if err != nil {
			t.Fatal(err)
		}
		closeBody(resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d", resp.StatusCode)
		}
		ex := f.events(t, audit.TypeHTTPExchange)
		if got := attempts(t, ex); len(got) != 2 || got[0] != 1 || got[1] != 2 {
			t.Fatalf("attempts = %v, want [1 2]", got)
		}
		if ex[0].summary["status"] != float64(503) || ex[1].summary["status"] != float64(200) {
			t.Fatalf("statuses = %v, %v", ex[0].summary["status"], ex[1].summary["status"])
		}
		if n := len(f.events(t, audit.TypeScopeDecision)); n != 2 {
			t.Fatalf("decisions = %d, want one per attempt", n)
		}
	})

	t.Run("post_not_retried", func(t *testing.T) {
		tg := newTarget(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
		f := newGateFixture(t, gateConfig{})
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, tg.url("api.example.com", "/"), strings.NewReader("x"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := f.sender(t).Do(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		closeBody(resp)
		if resp.StatusCode != http.StatusServiceUnavailable || len(f.events(t, audit.TypeHTTPExchange)) != 1 {
			t.Fatalf("status=%d exchanges=%d", resp.StatusCode, len(f.events(t, audit.TypeHTTPExchange)))
		}
	})

	t.Run("scope_denial_not_retried", func(t *testing.T) {
		dialer := &fakeDialer{}
		f := newGateFixture(t, gateConfig{gateOpts: nil})
		f.gate = transport.NewGate(f.projects, f.recorder, f.pool, transport.WithResolver(f.resolver), transport.WithDialFunc(dialer.dial))
		resp, err := f.sender(t).Do(context.Background(), get(t, "https://evil.example.org/x"))
		closeBody(resp)
		if !errors.Is(err, transport.ErrOutOfScope) {
			t.Fatalf("error = %v", err)
		}
		if len(dialer.dialed()) != 0 || f.resolver.totalCalls() != 0 {
			t.Fatalf("dials=%d resolves=%d", len(dialer.dialed()), f.resolver.totalCalls())
		}
		decisions := f.events(t, audit.TypeScopeDecision)
		if len(decisions) != 1 || decisions[0].summary["reason"] != "host_not_allowed" || decisions[0].summary["host"] != "evil.example.org" {
			t.Fatalf("decisions = %+v", decisions)
		}
	})

	t.Run("timeout_not_retried", func(t *testing.T) {
		tg := newTarget(t, func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(3 * time.Second):
			case <-r.Context().Done():
			}
		})
		f := newGateFixture(t, gateConfig{timeout: 1})
		resp, err := f.sender(t).Do(context.Background(), get(t, tg.url("api.example.com", "/")))
		closeBody(resp)
		if !errors.Is(err, transport.ErrTimeout) || len(f.events(t, audit.TypeHTTPExchange)) != 1 || tg.hits.Load() != 1 {
			t.Fatalf("err=%v exchanges=%d hits=%d", err, len(f.events(t, audit.TypeHTTPExchange)), tg.hits.Load())
		}
	})

	t.Run("with_no_retry", func(t *testing.T) {
		tg := newTarget(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
		f := newGateFixture(t, gateConfig{})
		resp, err := f.sender(t).Do(transport.WithNoRetry(context.Background()), get(t, tg.url("api.example.com", "/")))
		if err != nil {
			t.Fatal(err)
		}
		closeBody(resp)
		if resp.StatusCode != http.StatusServiceUnavailable || len(f.events(t, audit.TypeHTTPExchange)) != 1 {
			t.Fatalf("status=%d exchanges=%d", resp.StatusCode, len(f.events(t, audit.TypeHTTPExchange)))
		}
	})

	t.Run("max_retries", func(t *testing.T) {
		tg := newTarget(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) })
		f := newGateFixture(t, gateConfig{})
		resp, err := f.sender(t).Do(context.Background(), get(t, tg.url("api.example.com", "/")))
		if err != nil {
			t.Fatal(err)
		}
		closeBody(resp)
		if resp.StatusCode != http.StatusTooManyRequests || tg.hits.Load() != 3 {
			t.Fatalf("status=%d hits=%d, want 429 after 1+2 attempts", resp.StatusCode, tg.hits.Load())
		}
		if got := attempts(t, f.events(t, audit.TypeHTTPExchange)); len(got) != 3 || got[2] != 3 {
			t.Fatalf("attempts = %v", got)
		}
	})

	t.Run("retry_after_honored", func(t *testing.T) {
		var n atomic.Int64
		tg := newTarget(t, func(w http.ResponseWriter, _ *http.Request) {
			if n.Add(1) == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = w.Write([]byte("ok"))
		})
		f := newGateFixture(t, gateConfig{})
		start := time.Now()
		resp, err := f.sender(t).Do(context.Background(), get(t, tg.url("api.example.com", "/")))
		if err != nil {
			t.Fatal(err)
		}
		closeBody(resp)
		if resp.StatusCode != http.StatusOK || time.Since(start) < 900*time.Millisecond {
			t.Fatalf("status=%d elapsed=%v", resp.StatusCode, time.Since(start))
		}
	})

	t.Run("dial_failure_retried", func(t *testing.T) {
		tg := newTarget(t, nil)
		dialer := &fakeDialer{redirectTo: tg.Listener.Addr().String(), failFirst: 1}
		f := newGateFixture(t, gateConfig{})
		f.gate = transport.NewGate(f.projects, f.recorder, f.pool, transport.WithResolver(f.resolver), transport.WithDialFunc(dialer.dial))
		resp, err := f.sender(t).Do(context.Background(), get(t, tg.url("api.example.com", "/")))
		if err != nil {
			t.Fatal(err)
		}
		closeBody(resp)
		ex := f.events(t, audit.TypeHTTPExchange)
		if resp.StatusCode != http.StatusOK || len(ex) != 2 || ex[0].summary["error"] != "connection_error" || ex[1].summary["status"] != float64(200) {
			t.Fatalf("status=%d exchanges=%+v", resp.StatusCode, ex)
		}
	})
}

func TestGate_Redirect(t *testing.T) {
	t.Run("not_followed_by_default", func(t *testing.T) {
		second := newTarget(t, nil)
		first := newTarget(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, second.url("other.example.net", "/"), http.StatusFound)
		})
		f := newGateFixture(t, gateConfig{domains: []string{"api.example.com", "other.example.net"}})
		f.resolver.set("other.example.net", []string{"127.0.0.1"})
		resp, err := f.sender(t).Do(context.Background(), get(t, first.url("api.example.com", "/")))
		if err != nil {
			t.Fatal(err)
		}
		closeBody(resp)
		if resp.StatusCode != http.StatusFound || second.hits.Load() != 0 {
			t.Fatalf("status=%d second hits=%d", resp.StatusCode, second.hits.Load())
		}
	})

	t.Run("out_of_scope_hop", func(t *testing.T) {
		second := newTarget(t, nil)
		first := newTarget(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, second.url("evil.example.org", "/steal"), http.StatusFound)
		})
		f := newGateFixture(t, gateConfig{})
		f.resolver.set("evil.example.org", []string{"127.0.0.1"})
		resp, err := f.sender(t).Do(transport.WithFollowRedirects(context.Background(), 0), get(t, first.url("api.example.com", "/")))
		closeBody(resp)
		if !errors.Is(err, transport.ErrOutOfScope) || second.hits.Load() != 0 {
			t.Fatalf("err=%v second hits=%d", err, second.hits.Load())
		}
		exchanges := f.events(t, audit.TypeHTTPExchange)
		decisions := f.events(t, audit.TypeScopeDecision)
		if len(exchanges) != 1 || exchanges[0].summary["hop"] != float64(1) {
			t.Fatalf("exchanges = %+v", exchanges)
		}
		last := decisions[len(decisions)-1]
		if last.summary["decision"] != "denied" || last.summary["hop"] != float64(2) || last.summary["reason"] != "host_not_allowed" {
			t.Fatalf("hop-2 decision = %v", last.summary)
		}
	})

	t.Run("credentials_not_forwarded_cross_host", func(t *testing.T) {
		second := newTarget(t, nil)
		var sameHostAuth atomic.Value
		first := newTarget(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/start" {
				http.Redirect(w, r, "/same", http.StatusFound)
				return
			}
			sameHostAuth.Store(r.Header.Get("Authorization"))
			http.Redirect(w, r, second.url("other.example.net", "/landing"), http.StatusTemporaryRedirect)
		})
		f := newGateFixture(t, gateConfig{domains: []string{"api.example.com", "other.example.net"}})
		f.resolver.set("other.example.net", []string{"127.0.0.1"})
		req := get(t, first.url("api.example.com", "/start"))
		req.Header.Set("Authorization", "Bearer abc123")
		req.Header.Set("Cookie", "sid=xyz")
		req.Header.Set("X-Api-Key", "k-1")
		req.Header.Set("X-Trace", "t-1")
		resp, err := f.sender(t).Do(transport.WithFollowRedirects(context.Background(), 5), req)
		if err != nil {
			t.Fatal(err)
		}
		closeBody(resp)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d", resp.StatusCode)
		}
		if sameHostAuth.Load() != "Bearer abc123" {
			t.Fatalf("same-host hop lost Authorization: %v", sameHostAuth.Load())
		}
		got := second.receivedHeaders()
		if len(got) != 1 {
			t.Fatalf("second hits = %d", len(got))
		}
		for _, h := range []string{"Authorization", "Cookie", "X-Api-Key"} {
			if v := got[0].Get(h); v != "" {
				t.Fatalf("%s forwarded to another host: %q", h, v)
			}
		}
		if got[0].Get("X-Trace") != "t-1" {
			t.Fatal("non-sensitive header dropped")
		}
		var hops []float64
		for _, e := range f.events(t, audit.TypeHTTPExchange) {
			hops = append(hops, as[float64](t, e.summary["hop"]))
		}
		if len(hops) != 3 || hops[0] != 1 || hops[1] != 2 || hops[2] != 3 {
			t.Fatalf("exchange hops = %v", hops)
		}
	})

	t.Run("see_other_becomes_get", func(t *testing.T) {
		var method atomic.Value
		tg := newTarget(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/form" {
				http.Redirect(w, r, "/done", http.StatusSeeOther)
				return
			}
			method.Store(r.Method + ":" + r.Header.Get("Content-Type"))
		})
		f := newGateFixture(t, gateConfig{})
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, tg.url("api.example.com", "/form"), strings.NewReader("a=1"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := f.sender(t).Do(transport.WithFollowRedirects(context.Background(), 0), req)
		if err != nil {
			t.Fatal(err)
		}
		closeBody(resp)
		if method.Load() != "GET:" {
			t.Fatalf("redirected request = %v", method.Load())
		}
	})

	t.Run("max_hops", func(t *testing.T) {
		tg := newTarget(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/loop", http.StatusFound)
		})
		f := newGateFixture(t, gateConfig{})
		resp, err := f.sender(t).Do(transport.WithFollowRedirects(context.Background(), 2), get(t, tg.url("api.example.com", "/")))
		closeBody(resp)
		if !errors.Is(err, transport.ErrTooManyRedirects) {
			t.Fatalf("error = %v, want ErrTooManyRedirects", err)
		}
		if tg.hits.Load() != 3 {
			t.Fatalf("hits = %d, want 3 (original + 2 redirects)", tg.hits.Load())
		}
	})
}
