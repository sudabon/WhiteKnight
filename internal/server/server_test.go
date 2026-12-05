package server_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/server"
)

const testAliceToken = "alice-valid-token-0123456789abcdefghijklmnopqrstuvwxyz"

type stubPinger struct {
	err error
}

func (p *stubPinger) Ping(_ context.Context) error {
	return p.err
}

func newTestAuthenticator(t *testing.T) *auth.Authenticator {
	t.Helper()
	a, err := auth.NewAuthenticator([]config.Operator{
		{
			ID:          "alice",
			TokenSHA256: sha256.Sum256([]byte(testAliceToken)),
		},
	})
	if err != nil {
		t.Fatalf("NewAuthenticator: %v", err)
	}
	return a
}

func TestErrorHandler_MappingsAndNoInternalLeak(t *testing.T) {
	var logBuf bytes.Buffer
	e := server.New(server.Deps{
		Logger: server.NewLogger(&logBuf, slog.LevelDebug),
		Auth:   newTestAuthenticator(t),
		DB:     &stubPinger{},
		RegisterRoutes: []func(*echo.Group){
			func(g *echo.Group) {
				g.GET("/only-get", func(c echo.Context) error {
					return c.String(http.StatusOK, "ok")
				})
				g.POST("/invalid", func(_ echo.Context) error {
					return apierr.InvalidRequest("validation failed",
						apierr.Detail{Field: "name", Reason: "is required"},
						apierr.Detail{Field: "max_concurrency", Reason: "must be between 1 and 16"},
					)
				})
				g.GET("/boom", func(_ echo.Context) error {
					return errors.New("pq: syntax error in SELECT * FROM secrets at /var/lib/whiteknight/secret.sql")
				})
			},
		},
	})

	doReq := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(context.Background(), method, path, nil)
		req.Header.Set("Authorization", "Bearer "+testAliceToken)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		return rec
	}

	t.Run("404_not_found", func(t *testing.T) {
		rec := doReq(http.MethodGet, "/api/v1/unknown-resource")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", rec.Code)
		}
		var resp apierr.Response
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if resp.Error == nil || resp.Error.Code != apierr.CodeNotFound {
			t.Fatalf("error = %+v, want not_found", resp.Error)
		}
	})

	t.Run("405_method_not_allowed", func(t *testing.T) {
		rec := doReq(http.MethodDelete, "/api/v1/only-get")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("status = %d, want 405", rec.Code)
		}
		var resp apierr.Response
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if resp.Error == nil || resp.Error.Code != apierr.CodeMethodNotAllowed {
			t.Fatalf("error = %+v, want method_not_allowed", resp.Error)
		}
	})

	t.Run("422_with_details", func(t *testing.T) {
		rec := doReq(http.MethodPost, "/api/v1/invalid")
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status = %d, want 422", rec.Code)
		}
		var resp apierr.Response
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if resp.Error == nil || resp.Error.Code != apierr.CodeInvalidRequest || len(resp.Error.Details) != 2 {
			t.Fatalf("error = %+v, want invalid_request with 2 details", resp.Error)
		}
	})

	t.Run("500_hides_internal_details", func(t *testing.T) {
		rec := doReq(http.MethodGet, "/api/v1/boom")
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		body := rec.Body.String()
		for _, leaked := range []string{"SELECT", "secrets", "/var/lib/whiteknight", "pq:"} {
			if strings.Contains(body, leaked) {
				t.Errorf("500 response leaked internal detail %q: %s", leaked, body)
			}
		}
		var resp apierr.Response
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if resp.Error == nil || resp.Error.Code != apierr.CodeInternalError {
			t.Fatalf("error = %+v, want internal_error", resp.Error)
		}
	})
}

func TestRecover_NoStackInResponse(t *testing.T) {
	var logBuf bytes.Buffer
	e := server.New(server.Deps{
		Logger: server.NewLogger(&logBuf, slog.LevelInfo),
		Auth:   newTestAuthenticator(t),
		DB:     &stubPinger{},
		RegisterRoutes: []func(*echo.Group){
			func(g *echo.Group) {
				g.GET("/panic", func(_ echo.Context) error {
					panic("SECRET_PANIC_VALUE_12345")
				})
			},
		},
	})

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/panic", nil)
	req.Header.Set("Authorization", "Bearer "+testAliceToken)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	body := rec.Body.String()
	for _, forbidden := range []string{"SECRET_PANIC_VALUE_12345", "goroutine", ".go:"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("panic 500 response leaked %q: %s", forbidden, body)
		}
	}
	var resp apierr.Response
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Error == nil || resp.Error.Code != apierr.CodeInternalError {
		t.Fatalf("error = %+v, want internal_error", resp.Error)
	}
	if !strings.Contains(logBuf.String(), "panic recovered") {
		t.Errorf("expected panic log in server logs, got: %s", logBuf.String())
	}
}

func TestRequestLog_FieldsAndNoQueryOrHeaderLeak(t *testing.T) {
	var logBuf bytes.Buffer
	e := server.New(server.Deps{
		Logger: server.NewLogger(&logBuf, slog.LevelDebug),
		Auth:   newTestAuthenticator(t),
		DB:     &stubPinger{},
		RegisterRoutes: []func(*echo.Group){
			func(g *echo.Group) {
				g.GET("/ping", func(c echo.Context) error {
					return c.NoContent(http.StatusNoContent)
				})
			},
		},
	})

	querySentinel := "QUERY_SECRET_SENTINEL_999"
	headerSentinel := "HEADER_SECRET_SENTINEL_888"

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/ping?secret="+querySentinel, nil)
	req.Header.Set("Authorization", "Bearer "+testAliceToken)
	req.Header.Set("X-Custom-Secret", headerSentinel)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	if rec.Header().Get("X-Request-ID") == "" {
		t.Error("expected X-Request-ID response header")
	}

	rawLogs := logBuf.String()
	for _, sentinel := range []string{querySentinel, headerSentinel, testAliceToken} {
		if strings.Contains(rawLogs, sentinel) {
			t.Errorf("request log leaked %q: %s", sentinel, rawLogs)
		}
	}

	var entry map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(rawLogs)), &entry); err != nil {
		t.Fatalf("unmarshal log line: %v", err)
	}
	if entry["method"] != http.MethodGet {
		t.Errorf("method = %v, want GET", entry["method"])
	}
	if entry["path"] != "/api/v1/ping" {
		t.Errorf("path = %v, want /api/v1/ping", entry["path"])
	}
	if entry["status"] != float64(http.StatusNoContent) {
		t.Errorf("status = %v, want 204", entry["status"])
	}
	if entry["operator_id"] != "alice" {
		t.Errorf("operator_id = %v, want alice", entry["operator_id"])
	}
	if entry["request_id"] != rec.Header().Get("X-Request-ID") {
		t.Errorf("request_id = %v, want %q", entry["request_id"], rec.Header().Get("X-Request-ID"))
	}
}

func TestHealthz_HealthyAndUnavailable(t *testing.T) {
	t.Run("healthy_200_no_auth", func(t *testing.T) {
		e := server.New(server.Deps{
			Logger: server.NewLogger(&bytes.Buffer{}, slog.LevelInfo),
			Auth:   newTestAuthenticator(t),
			DB:     &stubPinger{err: nil},
		})
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if got := strings.TrimSpace(rec.Body.String()); got != `{"status":"ok"}` {
			t.Errorf("body = %q, want %q", got, `{"status":"ok"}`)
		}
	})

	t.Run("db_down_503_exact_body", func(t *testing.T) {
		e := server.New(server.Deps{
			Logger: server.NewLogger(&bytes.Buffer{}, slog.LevelInfo),
			Auth:   newTestAuthenticator(t),
			DB:     &stubPinger{err: errors.New("dial tcp 127.0.0.1:5432: connection refused (postgres://secret)")},
		})
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", rec.Code)
		}
		if got := strings.TrimSpace(rec.Body.String()); got != `{"status":"unavailable"}` {
			t.Errorf("body = %q, want exact %q", got, `{"status":"unavailable"}`)
		}
	})
}

func TestAuth_Uniform401AndEvaluatedBeforeRouting(t *testing.T) {
	sideEffectCount := 0
	e := server.New(server.Deps{
		Logger: server.NewLogger(&bytes.Buffer{}, slog.LevelInfo),
		Auth:   newTestAuthenticator(t),
		DB:     &stubPinger{},
		RegisterRoutes: []func(*echo.Group){
			func(g *echo.Group) {
				g.GET("/projects", func(c echo.Context) error {
					id, _ := auth.OperatorID(c.Request().Context())
					return c.JSON(http.StatusOK, map[string]string{"operator": id})
				})
				g.GET("/projects/:id", func(_ echo.Context) error {
					sideEffectCount++
					return apierr.NotFound("not found")
				})
				g.POST("/projects", func(_ echo.Context) error {
					sideEffectCount++
					return apierr.InvalidRequest("bad metadata")
				})
			},
		},
	})

	type failureCase struct {
		name string
		req  func() *http.Request
	}
	cases := []failureCase{
		{
			name: "no_header",
			req: func() *http.Request {
				return httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/projects", nil)
			},
		},
		{
			name: "basic_scheme",
			req: func() *http.Request {
				r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/projects", nil)
				r.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
				return r
			},
		},
		{
			name: "unregistered_token",
			req: func() *http.Request {
				r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/projects", nil)
				r.Header.Set("Authorization", "Bearer unknown-token-0123456789abcdefghijklmnopqrstuvwxyz")
				return r
			},
		},
		{
			name: "empty_bearer_token",
			req: func() *http.Request {
				r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/projects", nil)
				r.Header.Set("Authorization", "Bearer ")
				return r
			},
		},
		{
			name: "query_param_ignored",
			req: func() *http.Request {
				return httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/projects?access_token="+testAliceToken, nil)
			},
		},
		{
			name: "cookie_ignored",
			req: func() *http.Request {
				r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/projects", nil)
				r.AddCookie(&http.Cookie{
					Name:     "access_token",
					Value:    testAliceToken,
					Secure:   true,
					HttpOnly: true,
					SameSite: http.SameSiteStrictMode,
				})
				return r
			},
		},
	}

	var baselineBody string
	var baselineContentType string
	var baselineWWWAuth string

	for i, tc := range cases {
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, tc.req())

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status = %d, want 401", tc.name, rec.Code)
		}
		wwwAuth := rec.Header().Get("WWW-Authenticate")
		if wwwAuth != "Bearer" {
			t.Fatalf("%s: WWW-Authenticate = %q, want Bearer", tc.name, wwwAuth)
		}
		if i == 0 {
			baselineBody = rec.Body.String()
			baselineContentType = rec.Header().Get("Content-Type")
			baselineWWWAuth = wwwAuth
		} else {
			if rec.Body.String() != baselineBody {
				t.Errorf("%s: body differs from baseline:\ngot:  %q\nwant: %q", tc.name, rec.Body.String(), baselineBody)
			}
			if rec.Header().Get("Content-Type") != baselineContentType {
				t.Errorf("%s: Content-Type = %q, want %q", tc.name, rec.Header().Get("Content-Type"), baselineContentType)
			}
			if wwwAuth != baselineWWWAuth {
				t.Errorf("%s: WWW-Authenticate = %q, want %q", tc.name, wwwAuth, baselineWWWAuth)
			}
		}
	}

	// Unauthenticated requests to undefined route, nonexistent project ID, and invalid POST /projects all return 401 with zero side effects.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/does-not-exist"},
		{http.MethodGet, "/api/v1/projects/00000000-0000-0000-0000-000000000000"},
		{http.MethodPost, "/api/v1/projects"},
	} {
		req := httptest.NewRequestWithContext(context.Background(), tc.method, tc.path, strings.NewReader("not-multipart"))
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("unauthenticated %s %s: status = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}
	if sideEffectCount != 0 {
		t.Errorf("handlers executed %d times despite failed auth", sideEffectCount)
	}

	// Case-insensitive Bearer scheme succeeds.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/projects", nil)
	req.Header.Set("Authorization", "bEaReR "+testAliceToken)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("case-insensitive bearer: status = %d, want 200", rec.Code)
	}
}

func TestAuth_TokenNeverLogged(t *testing.T) {
	var logBuf bytes.Buffer
	e := server.New(server.Deps{
		Logger: server.NewLogger(&logBuf, slog.LevelDebug),
		Auth:   newTestAuthenticator(t),
		DB:     &stubPinger{},
		RegisterRoutes: []func(*echo.Group){
			func(g *echo.Group) {
				g.GET("/ping", func(c echo.Context) error {
					return c.JSON(http.StatusOK, map[string]string{"ok": "true"})
				})
			},
		},
	})

	invalidToken := "invalid-secret-token-never-log-0123456789abcdef"

	for _, tok := range []string{testAliceToken, invalidToken} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/ping", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)

		if strings.Contains(rec.Body.String(), tok) {
			t.Errorf("response body leaked token %q", tok)
		}
		for k, vals := range rec.Header() {
			for _, v := range vals {
				if strings.Contains(v, tok) {
					t.Errorf("response header %s leaked token %q", k, tok)
				}
			}
		}
	}

	logs := logBuf.String()
	for _, tok := range []string{testAliceToken, invalidToken} {
		if strings.Contains(logs, tok) {
			t.Errorf("server logs leaked token %q:\n%s", tok, logs)
		}
	}
}
