package transport_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/server"
	"github.com/sudabon/whiteknight/internal/transport"
)

const acceptanceToken = "phase0-acceptance-operator-token-0123456789"

// auditEvents fetches the project's audit events through GET /api/v1/projects/{id}/audit.
func auditEvents(t *testing.T, f *gateFixture, projectID uuid.UUID, query string) []map[string]any {
	t.Helper()
	authn, err := auth.NewAuthenticator([]config.Operator{{ID: "op-1", TokenSHA256: sha256.Sum256([]byte(acceptanceToken))}})
	if err != nil {
		t.Fatal(err)
	}
	h := audit.NewHandler(f.store, f.pool, mask.New(f.secrets))
	e := server.New(server.Deps{
		Logger:         server.NewLogger(&bytes.Buffer{}, slog.LevelInfo),
		Auth:           authn,
		DB:             f.pool,
		RegisterRoutes: []func(*echo.Group){h.RegisterRoutes},
	})
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/projects/"+projectID.String()+"/audit?"+query, nil)
	req.Header.Set("Authorization", "Bearer "+acceptanceToken)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET audit = %d %s", rec.Code, rec.Body.String())
	}
	var page struct {
		Events []map[string]any `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	return page.Events
}

func summaryOf(t *testing.T, ev map[string]any) map[string]any {
	t.Helper()
	return as[map[string]any](t, ev["summary"])
}

// TestPhase0_OutOfScopeRejectedAndAudited is the Phase 0 acceptance test: a
// request outside the allowlist is rejected by the Sender before it reaches
// the destination, and the rejection is visible in the audit API.
func TestPhase0_OutOfScopeRejectedAndAudited(t *testing.T) {
	tg := newTarget(t, nil) // httptest server on 127.0.0.1 with a request counter

	t.Run("a_host_not_in_allowlist", func(t *testing.T) {
		f := newGateFixture(t, gateConfig{domains: []string{"api.example.com"}, cidrs: []string{}})
		before := tg.hits.Load()

		resp, err := f.sender(t).Do(context.Background(), get(t, tg.URL+"/orders/1"))
		closeBody(resp)
		if !errors.Is(err, transport.ErrOutOfScope) {
			t.Fatalf("error = %v, want ErrOutOfScope", err)
		}
		if got := tg.hits.Load() - before; got != 0 {
			t.Fatalf("local server received %d requests, want 0", got)
		}
		events := auditEvents(t, f, f.projectID, "type=scope_decision")
		if len(events) != 1 {
			t.Fatalf("scope_decision events = %d, want 1", len(events))
		}
		s := summaryOf(t, events[0])
		if s["decision"] != "denied" || s["reason"] != "host_not_allowed" || s["host"] != "127.0.0.1" {
			t.Fatalf("scope_decision summary = %v", s)
		}
	})

	t.Run("b_allowlisted_host_resolving_to_loopback", func(t *testing.T) {
		f := newGateFixture(t, gateConfig{domains: []string{"api.example.com"}, cidrs: []string{}})
		f.resolver.set("api.example.com", []string{"127.0.0.1"})
		before := tg.hits.Load()

		resp, err := f.sender(t).Do(context.Background(), get(t, tg.url("api.example.com", "/orders/1")))
		closeBody(resp)
		var se *transport.ScopeError
		if !errors.As(err, &se) || se.Reason != transport.ReasonInternalAddressBlocked {
			t.Fatalf("error = %v, want internal_address_blocked", err)
		}
		if got := tg.hits.Load() - before; got != 0 {
			t.Fatalf("local server received %d requests, want 0", got)
		}
		events := auditEvents(t, f, f.projectID, "type=scope_decision")
		if len(events) != 1 || summaryOf(t, events[0])["reason"] != "internal_address_blocked" {
			t.Fatalf("scope_decision events = %v", events)
		}
	})

	t.Run("c_loopback_explicitly_allowed", func(t *testing.T) {
		f := newGateFixture(t, gateConfig{domains: []string{"api.example.com"}, cidrs: []string{"127.0.0.1/32"}})
		f.resolver.set("api.example.com", []string{"127.0.0.1"})
		before := tg.hits.Load()

		resp, err := f.sender(t).Do(context.Background(), get(t, tg.url("api.example.com", "/orders/1")))
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		closeBody(resp)
		if got := tg.hits.Load() - before; got != 1 {
			t.Fatalf("local server received %d requests, want 1", got)
		}
		exchanges := auditEvents(t, f, f.projectID, "type=http_exchange")
		if len(exchanges) != 1 || summaryOf(t, exchanges[0])["status"] != float64(http.StatusOK) {
			t.Fatalf("http_exchange events = %v", exchanges)
		}
		decisions := auditEvents(t, f, f.projectID, "type=scope_decision")
		if len(decisions) != 1 || summaryOf(t, decisions[0])["decision"] != "allowed" {
			t.Fatalf("scope_decision events = %v", decisions)
		}
		if summaryOf(t, exchanges[0])["scope_decision_id"] != decisions[0]["id"] {
			t.Fatal("http_exchange does not reference its scope_decision")
		}
	})
}
