package transport_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/transport"
)

func TestErrors_ScopeErrorIsOutOfScope(t *testing.T) {
	var err error = &transport.ScopeError{Reason: transport.ReasonHostNotAllowed, Host: "evil.example.org"}
	wrapped := fmt.Errorf("check: %w", err)
	if !errors.Is(wrapped, transport.ErrOutOfScope) {
		t.Fatal("ScopeError does not satisfy ErrOutOfScope")
	}
	var se *transport.ScopeError
	if !errors.As(wrapped, &se) || se.Reason != "host_not_allowed" || se.Host != "evil.example.org" {
		t.Fatalf("errors.As = %+v", se)
	}
	if errors.Is(errors.New("other"), transport.ErrOutOfScope) {
		t.Fatal("unrelated error matched ErrOutOfScope")
	}
}

func TestErrors_SendPathReturnsTypedErrors(t *testing.T) {
	f := newGateFixture(t, gateConfig{})
	f.resolver.fail("api.example.com", errors.New("SERVFAIL"))
	resp, err := f.sender(t).Do(context.Background(), get(t, "https://api.example.com/?token=abc"))
	closeBody(resp)
	if !errors.Is(err, transport.ErrResolution) || errors.Is(err, transport.ErrOutOfScope) {
		t.Fatalf("resolution error = %v", err)
	}
	resp, err = f.sender(t).Do(context.Background(), get(t, "ftp://api.example.com/x"))
	closeBody(resp)
	var se *transport.ScopeError
	if !errors.As(err, &se) || se.Reason != transport.ReasonSchemeNotAllowed {
		t.Fatalf("scheme error = %v", err)
	}
	if strings.Contains(err.Error(), "token=abc") {
		t.Fatalf("error leaks the URL: %v", err)
	}
}

func TestHTTPError_MapsOutOfScopeTo403(t *testing.T) {
	ae := transport.HTTPError(fmt.Errorf("send: %w", &transport.ScopeError{Reason: transport.ReasonHostNotAllowed, Host: "evil.example.org"}))
	if ae == nil || ae.Status != http.StatusForbidden || ae.Code != "out_of_scope" {
		t.Fatalf("HTTPError = %+v", ae)
	}
	raw, err := json.Marshal(apierr.Response{Error: ae})
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if body.Error.Code != "out_of_scope" || body.Error.Message == "" {
		t.Fatalf("body = %s", raw)
	}
	if transport.HTTPError(errors.New("other")) != nil {
		t.Fatal("non-scope error mapped")
	}
	if transport.HTTPError(transport.ErrResolution) != nil {
		t.Fatal("resolution error mapped to out_of_scope")
	}
}

func TestGatePrecheck_NoTrafficNoAudit(t *testing.T) {
	dialer := &fakeDialer{}
	f := newGateFixture(t, gateConfig{})
	f.gate = transport.NewGate(f.projects, f.recorder, f.pool, transport.WithResolver(f.resolver), transport.WithDialFunc(dialer.dial))

	d, err := f.gate.Precheck(context.Background(), f.projectID, "https://evil.example.org/x")
	if err != nil {
		t.Fatal(err)
	}
	if d.Allowed || d.Reason != transport.ReasonHostNotAllowed {
		t.Fatalf("decision = %+v", d)
	}
	d, err = f.gate.Precheck(context.Background(), f.projectID, "https://api.example.com/x")
	if err != nil || !d.Allowed || d.MatchedEntry != "api.example.com" {
		t.Fatalf("decision = %+v, %v", d, err)
	}
	if f.resolver.totalCalls() != 0 || len(dialer.dialed()) != 0 {
		t.Fatalf("precheck caused traffic: resolves=%d dials=%d", f.resolver.totalCalls(), len(dialer.dialed()))
	}
	if n := len(f.events(t)); n != 0 {
		t.Fatalf("precheck recorded %d events", n)
	}
}

func TestGatePrecheck_AllowedStillCheckedAtSend(t *testing.T) {
	tg := newTarget(t, nil)
	f := newGateFixture(t, gateConfig{cidrs: []string{}})

	d, err := f.gate.Precheck(context.Background(), f.projectID, tg.url("api.example.com", "/"))
	if err != nil || !d.Allowed {
		t.Fatalf("precheck = %+v, %v", d, err)
	}
	resp, err := f.sender(t).Do(context.Background(), get(t, tg.url("api.example.com", "/")))
	closeBody(resp)
	var se *transport.ScopeError
	if !errors.As(err, &se) || se.Reason != transport.ReasonInternalAddressBlocked || tg.hits.Load() != 0 {
		t.Fatalf("send err = %v hits = %d", err, tg.hits.Load())
	}
}

func TestConfig_SenderDefaults(t *testing.T) {
	want := transport.Options{MaxRetries: 2, MaxRedirects: 5, MaxBodyBytes: 10 << 20, IdleConnTimeout: 30 * time.Second}
	if got := transport.DefaultOptions(); got != want {
		t.Fatalf("DefaultOptions = %+v, want %+v", got, want)
	}
	env := map[string]string{
		"WK_DATABASE_URL":       "postgres://localhost/wk",
		"WK_OPERATORS_FILE":     "/etc/wk/operators.yaml",
		"WK_KEKS":               "k1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		"WK_ACTIVE_KEK_ID":      "k1",
		"WK_BLOB_DIR":           "/var/lib/wk/blobs",
		"WK_INTAKE_SOURCES_DIR": "/var/lib/wk/sources",
	}
	cfg, err := config.LoadFrom(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	if err != nil {
		t.Fatal(err)
	}
	if got := transport.OptionsFromConfig(cfg.Sender); got != want {
		t.Fatalf("OptionsFromConfig = %+v, want %+v", got, want)
	}
}

func TestLogs_ContainNoSecrets(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	tg := newTarget(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Set-Cookie", "sid=abc123")
		_, _ = w.Write([]byte(`{"token":"tok-userA-001"}`))
	})
	f := newGateFixture(t, gateConfig{gateOpts: []transport.GateOption{transport.WithLogger(logger)}})
	f.secrets.set("tok-userA-001")

	send := func(s transport.Sender, rawURL string) error {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, rawURL, strings.NewReader(`{"owner":"tok-userA-001"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer abc123")
		resp, err := s.Do(context.Background(), req)
		closeBody(resp)
		return err
	}
	var errs []error
	errs = append(errs, send(f.sender(t), tg.url("api.example.com", "/orders?owner=tok-userA-001")))
	errs = append(errs, send(f.sender(t), "https://evil.example.org/?token=tok-userA-001&auth=Bearer%20abc123"))
	errs = append(errs, send(f.sender(t), "http://api.example.com:1/?owner=tok-userA-001"))

	failing := transport.NewGate(f.projects, f.recorder, failingDB{}, transport.WithResolver(f.resolver), transport.WithLogger(logger))
	s, err := failing.ForProject(context.Background(), f.projectID)
	if err != nil {
		t.Fatal(err)
	}
	errs = append(errs, send(s, tg.url("api.example.com", "/orders?owner=tok-userA-001")))

	if logs.Len() == 0 {
		t.Fatal("no logs captured")
	}
	for _, secret := range []string{"abc123", "tok-userA-001"} {
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("logs contain %q:\n%s", secret, logs.String())
		}
		for _, e := range errs {
			if e != nil && strings.Contains(e.Error(), secret) {
				t.Fatalf("returned error contains %q: %v", secret, e)
			}
		}
	}
	if !strings.Contains(logs.String(), `"event_id"`) || !strings.Contains(logs.String(), `"host":"api.example.com"`) {
		t.Fatalf("logs lack host/event_id:\n%s", logs.String())
	}
	if !errors.Is(errs[3], audit.ErrRecordFailed) {
		t.Fatalf("audit outage error = %v, want ErrRecordFailed", errs[3])
	}
}
