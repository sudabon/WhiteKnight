package audit_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/server"
)

const apiToken = "test-operator-token-0123456789abcdef"

type apiEvent struct {
	ID          string          `json:"id"`
	ProjectID   string          `json:"project_id"`
	Type        string          `json:"type"`
	OccurredAt  string          `json:"occurred_at"`
	Actor       audit.Actor     `json:"actor"`
	Summary     map[string]any  `json:"summary"`
	Detail      json.RawMessage `json:"detail"`
	DetailError string          `json:"detail_error"`
}

type apiPage struct {
	Events     []apiEvent `json:"events"`
	NextCursor *string    `json:"next_cursor"`
}

func newAPI(t *testing.T, f *fixture) *echo.Echo {
	t.Helper()
	authn, err := auth.NewAuthenticator([]config.Operator{{ID: "op-1", TokenSHA256: sha256.Sum256([]byte(apiToken))}})
	if err != nil {
		t.Fatal(err)
	}
	h := audit.NewHandler(f.store, f.pool, mask.New(f.secrets))
	return server.New(server.Deps{
		Logger:         server.NewLogger(&bytes.Buffer{}, 0),
		Auth:           authn,
		DB:             f.pool,
		RegisterRoutes: []func(*echo.Group){h.RegisterRoutes},
	})
}

func call(t *testing.T, e *echo.Echo, method, target string, authenticated bool) (int, []byte) {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), method, target, nil)
	if authenticated {
		req.Header.Set("Authorization", "Bearer "+apiToken)
	}
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func getPage(t *testing.T, e *echo.Echo, target string) apiPage {
	t.Helper()
	code, body := call(t, e, http.MethodGet, target, true)
	if code != http.StatusOK {
		t.Fatalf("GET %s = %d %s", target, code, body)
	}
	var page apiPage
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatalf("decode page: %v: %s", err, body)
	}
	return page
}

func auditPath(projectID uuid.UUID, query string) string {
	p := "/api/v1/projects/" + projectID.String() + "/audit"
	if query != "" {
		p += "?" + query
	}
	return p
}

func TestAuditAPI_FilterByTypeAndSince(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2025, 12, 31, 23, 0, 0, 0, time.UTC)
	f := newFixture(t, audit.WithClock(func() time.Time { return now }))
	projectID := f.seedProject(t)

	record := func(typ audit.EventType) {
		t.Helper()
		var err error
		switch typ {
		case audit.TypeScopeDecision:
			_, err = f.recorder.RecordScopeDecision(ctx, f.pool, audit.ScopeDecisionInput{
				ProjectID: projectID, Actor: audit.System(), Allowed: true, Method: "GET", Host: "api.example.com", Hop: 1, Attempt: 1,
			})
		case audit.TypeHTTPExchange:
			_, err = f.recorder.RecordExchange(ctx, f.pool, exchangeInput(projectID))
		case audit.TypeApproval:
			_, err = f.recorder.RecordApproval(ctx, f.pool, audit.ApprovalInput{
				ProjectID: projectID, Actor: audit.Operator("op-1"), Operation: audit.ApprovalGranted, Classes: []string{"bola"},
			})
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	// Before the window.
	record(audit.TypeScopeDecision)
	record(audit.TypeHTTPExchange)
	// Inside the window.
	now = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	record(audit.TypeScopeDecision)
	now = now.Add(time.Minute)
	record(audit.TypeApproval)
	record(audit.TypeHTTPExchange)
	now = now.Add(time.Minute)
	record(audit.TypeScopeDecision)

	e := newAPI(t, f)
	page := getPage(t, e, auditPath(projectID, "type=scope_decision,http_exchange&since=2026-01-01T00:00:00Z"))
	var types []string
	for _, ev := range page.Events {
		types = append(types, ev.Type)
		if ev.OccurredAt < "2026-01-01T00:00:00.000Z" {
			t.Fatalf("event before since: %s", ev.OccurredAt)
		}
		if ev.ProjectID != projectID.String() || ev.Detail == nil {
			t.Fatalf("event = %+v", ev)
		}
	}
	if strings.Join(types, ",") != "scope_decision,http_exchange,scope_decision" {
		t.Fatalf("types = %v", types)
	}
	if page.NextCursor != nil {
		t.Fatalf("next_cursor = %v", *page.NextCursor)
	}
	if page.Events[0].OccurredAt != "2026-01-01T00:00:00.000Z" || page.Events[0].Actor != audit.System() {
		t.Fatalf("first event = %+v", page.Events[0])
	}

	until := getPage(t, e, auditPath(projectID, "until="+url.QueryEscape("2026-01-01T00:01:00Z")))
	if len(until.Events) != 3 { // two before the window plus the one at 00:00 (until is exclusive)
		t.Fatalf("until filter returned %d events", len(until.Events))
	}
}

func TestAuditAPI_Paging250(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	projectID := f.seedProject(t)
	for range 250 {
		if _, err := f.recorder.RecordScopeDecision(ctx, f.pool, audit.ScopeDecisionInput{
			ProjectID: projectID, Actor: audit.System(), Allowed: true, Method: "GET", Host: "api.example.com", Hop: 1, Attempt: 1,
		}); err != nil {
			t.Fatal(err)
		}
	}
	e := newAPI(t, f)

	seen := map[string]bool{}
	var order []string
	query := "limit=100"
	requests := 0
	for {
		requests++
		page := getPage(t, e, auditPath(projectID, query))
		for _, ev := range page.Events {
			if seen[ev.ID] {
				t.Fatalf("duplicate event %s", ev.ID)
			}
			seen[ev.ID] = true
			order = append(order, ev.ID)
		}
		if page.NextCursor == nil {
			break
		}
		if requests > 3 {
			t.Fatal("too many pages")
		}
		query = "limit=100&cursor=" + url.QueryEscape(*page.NextCursor)
	}
	if requests != 3 || len(seen) != 250 {
		t.Fatalf("requests=%d events=%d", requests, len(seen))
	}
	stored := f.list(t, projectID)
	for i, ev := range stored {
		if order[i] != ev.ID.String() {
			t.Fatalf("event %d out of order", i)
		}
	}
	if page := getPage(t, e, auditPath(projectID, "")); len(page.Events) != audit.DefaultPageLimit || page.NextCursor == nil {
		t.Fatalf("default limit page = %d events", len(page.Events))
	}
}

func TestAuditAPI_RemaskWithLaterSecrets(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	projectID := f.seedProject(t)

	in := exchangeInput(projectID)
	in.Request.URL = "https://api.example.com/orders?ref=later-secret-XYZ"
	in.Request.Header = map[string][]string{"Authorization": {"Bearer abc123"}, "Cookie": {"sid=xyz"}, "X-Ref": {"later-secret-XYZ"}}
	in.Response.Body = []byte(`{"ref":"later-secret-XYZ","name":"alice"}`)
	if _, err := f.recorder.RecordExchange(ctx, f.pool, in); err != nil {
		t.Fatal(err)
	}

	// Registered only after the exchange was recorded.
	f.secrets.set("later-secret-XYZ")
	page := getPage(t, newAPI(t, f), auditPath(projectID, ""))
	if len(page.Events) != 1 {
		t.Fatalf("events = %d", len(page.Events))
	}
	shown := string(page.Events[0].Detail)
	for _, secret := range []string{"later-secret-XYZ", "abc123", "xyz"} {
		if strings.Contains(shown, secret) {
			t.Fatalf("display contains %q: %s", secret, shown)
		}
	}
	var detail map[string]any
	if err := json.Unmarshal(page.Events[0].Detail, &detail); err != nil {
		t.Fatal(err)
	}
	if body := as[map[string]any](t, detail["response"])["body"]; body != `{"ref":"****","name":"alice"}` {
		t.Fatalf("body = %v", body)
	}
}

func TestAuditAPI_DisplayTruncation64KiB(t *testing.T) {
	f := newFixture(t)
	projectID := f.seedProject(t)
	in := exchangeInput(projectID)
	in.Response.Body = bytes.Repeat([]byte("a"), 100<<10)
	if _, err := f.recorder.RecordExchange(context.Background(), f.pool, in); err != nil {
		t.Fatal(err)
	}
	page := getPage(t, newAPI(t, f), auditPath(projectID, ""))
	var detail map[string]any
	if err := json.Unmarshal(page.Events[0].Detail, &detail); err != nil {
		t.Fatal(err)
	}
	resp := as[map[string]any](t, detail["response"])
	if body := as[string](t, resp["body"]); len(body) != 64<<10 || resp["body_truncated"] != true || resp["body_encoding"] != "utf8" {
		t.Fatalf("body len=%d truncated=%v encoding=%v", len(body), resp["body_truncated"], resp["body_encoding"])
	}
	req := as[map[string]any](t, detail["request"])
	if req["body_truncated"] != false {
		t.Fatalf("small request body marked truncated: %v", req)
	}
}

func TestAuditAPI_BinaryBodyBase64(t *testing.T) {
	f := newFixture(t)
	projectID := f.seedProject(t)
	binary := []byte{0xff, 0xfe, 0x00, 0x01, 0x80, 'P', 'N', 'G'}
	in := exchangeInput(projectID)
	in.Response.Body = binary
	if _, err := f.recorder.RecordExchange(context.Background(), f.pool, in); err != nil {
		t.Fatal(err)
	}
	page := getPage(t, newAPI(t, f), auditPath(projectID, ""))
	var detail map[string]any
	if err := json.Unmarshal(page.Events[0].Detail, &detail); err != nil {
		t.Fatal(err)
	}
	resp := as[map[string]any](t, detail["response"])
	if resp["body_encoding"] != "base64" {
		t.Fatalf("encoding = %v", resp["body_encoding"])
	}
	decoded, err := base64.StdEncoding.DecodeString(as[string](t, resp["body"]))
	if err != nil || !bytes.Equal(decoded, binary) {
		t.Fatalf("decoded = %v, %v", decoded, err)
	}
	if as[map[string]any](t, detail["request"])["body_encoding"] != "utf8" {
		t.Fatal("text request body not utf8")
	}
}

func TestAuditAPI_DecryptionFailureIsolated(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	projectID := f.seedProject(t)
	const marker = "MARKER-visible-through-api"
	var ids []uuid.UUID
	for range 3 {
		in := exchangeInput(projectID)
		in.Response.Body = []byte(marker)
		id, err := f.recorder.RecordExchange(ctx, f.pool, in)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}

	conn, err := f.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `SET session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	// Flip the last byte of the middle event's ciphertext (GCM tag).
	if _, err := conn.Exec(ctx, `
		UPDATE audit_events
		SET detail_ciphertext = overlay(detail_ciphertext PLACING decode(lpad(to_hex(get_byte(detail_ciphertext, length(detail_ciphertext) - 1) # 255), 2, '0'), 'hex')
		                                FROM length(detail_ciphertext) FOR 1)
		WHERE id = $1`, ids[1]); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	_, _ = conn.Exec(ctx, `SET session_replication_role = origin`)
	conn.Release()

	page := getPage(t, newAPI(t, f), auditPath(projectID, ""))
	if len(page.Events) != 3 {
		t.Fatalf("events = %d", len(page.Events))
	}
	for i, ev := range page.Events {
		if i == 1 {
			if string(ev.Detail) != "null" || ev.DetailError != "decryption_failed" {
				t.Fatalf("tampered event = detail %s error %q", ev.Detail, ev.DetailError)
			}
			if ev.Summary["status"] != float64(201) {
				t.Fatalf("tampered event summary lost: %v", ev.Summary)
			}
			continue
		}
		if ev.DetailError != "" || !strings.Contains(string(ev.Detail), marker) {
			t.Fatalf("intact event %d = detail %s error %q", i, ev.Detail, ev.DetailError)
		}
	}
}

func TestAuditAPI_Errors(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	projectID := f.seedProject(t)
	if _, err := f.recorder.RecordExchange(ctx, f.pool, exchangeInput(projectID)); err != nil {
		t.Fatal(err)
	}
	e := newAPI(t, f)

	expectError := func(t *testing.T, code int, body []byte, wantStatus int, wantCode string) {
		t.Helper()
		if code != wantStatus {
			t.Fatalf("status = %d, want %d: %s", code, wantStatus, body)
		}
		var resp struct {
			Error *struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(body, &resp); err != nil || resp.Error == nil {
			t.Fatalf("error body = %s (%v)", body, err)
		}
		if resp.Error.Code != wantCode || resp.Error.Message == "" {
			t.Fatalf("error = %+v, want code %s", resp.Error, wantCode)
		}
	}

	t.Run("unauthenticated", func(t *testing.T) {
		code, body := call(t, e, http.MethodGet, auditPath(projectID, ""), false)
		expectError(t, code, body, http.StatusUnauthorized, "unauthorized")
	})
	t.Run("unknown_project", func(t *testing.T) {
		code, body := call(t, e, http.MethodGet, auditPath(uuid.New(), ""), true)
		expectError(t, code, body, http.StatusNotFound, "not_found")
	})
	t.Run("malformed_project_id", func(t *testing.T) {
		code, body := call(t, e, http.MethodGet, "/api/v1/projects/not-a-uuid/audit", true)
		expectError(t, code, body, http.StatusNotFound, "not_found")
	})
	badCursor := base64.RawURLEncoding.EncodeToString([]byte("seq:-1"))
	for name, query := range map[string]string{
		"undefined_type":    "type=custom_event",
		"partly_undefined":  "type=scope_decision,custom_event",
		"non_rfc3339_since": "since=2026-01-01",
		"non_rfc3339_until": "until=yesterday",
		"since_eq_until":    "since=2026-01-01T00:00:00Z&until=2026-01-01T00:00:00Z",
		"since_after_until": "since=2026-01-02T00:00:00Z&until=2026-01-01T00:00:00Z",
		"limit_zero":        "limit=0",
		"limit_too_big":     "limit=501",
		"limit_not_number":  "limit=abc",
		"cursor_garbage":    "cursor=%21%21%21",
		"cursor_not_base64": "cursor=***",
		"cursor_negative":   "cursor=" + badCursor,
	} {
		t.Run(name, func(t *testing.T) {
			code, body := call(t, e, http.MethodGet, auditPath(projectID, query), true)
			expectError(t, code, body, http.StatusUnprocessableEntity, "invalid_request")
		})
	}
	t.Run("no_mutation_routes", func(t *testing.T) {
		before := f.countEvents(t)
		for _, method := range []string{http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodPost} {
			code, body := call(t, e, method, auditPath(projectID, ""), true)
			if code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
				t.Fatalf("%s = %d %s", method, code, body)
			}
		}
		if after := f.countEvents(t); after != before {
			t.Fatalf("event count changed %d -> %d", before, after)
		}
	})
	t.Run("boundary_limits_accepted", func(t *testing.T) {
		for _, q := range []string{"limit=1", "limit=500"} {
			if code, body := call(t, e, http.MethodGet, auditPath(projectID, q), true); code != http.StatusOK {
				t.Fatalf("%s = %d %s", q, code, body)
			}
		}
	})
}
