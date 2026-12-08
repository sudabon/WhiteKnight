package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServeWebConsole(t *testing.T) {
	_, dbURL := testSuite.NewDB(t)
	const token = "web-console-test-token-0123456789abcdefghijkl"
	operators, _ := writeOperatorsFile(t, "web-operator", token)
	env := map[string]string{
		"WK_HTTP_ADDR":          "127.0.0.1:0",
		"WK_DATABASE_URL":       dbURL,
		"WK_OPERATORS_FILE":     operators,
		"WK_KEKS":               "k1:" + makeTestKEKB64(1),
		"WK_ACTIVE_KEK_ID":      "k1",
		"WK_BLOB_DIR":           t.TempDir(),
		"WK_INTAKE_SOURCES_DIR": t.TempDir(),
	}
	dist := t.TempDir()
	const index = "<!doctype html><title>Web console test</title>"
	if err := os.WriteFile(filepath.Join(dist, "index.html"), []byte(index), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("invalid_index_fails_startup", func(t *testing.T) {
		env["WK_WEB_DIR"] = t.TempDir()
		application, err := bootApp(t.Context(), lookupFromMap(env), io.Discard, bootOptions{})
		if application != nil {
			_ = application.listener.Close()
			application.shutdownResources()
		}
		if err == nil || !strings.Contains(err.Error(), "WK_WEB_DIR") {
			t.Fatalf("bootApp error = %v, want WK_WEB_DIR error", err)
		}
	})

	for _, enabled := range []bool{false, true} {
		name := "disabled"
		rootStatus, rootBody := http.StatusNotFound, "not_found"
		if enabled {
			env["WK_WEB_DIR"] = dist
			name = "enabled"
			rootStatus, rootBody = http.StatusOK, index
		} else {
			delete(env, "WK_WEB_DIR")
		}
		t.Run(name, func(t *testing.T) {
			application, err := bootApp(t.Context(), lookupFromMap(env), io.Discard, bootOptions{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = application.listener.Close()
				application.shutdownResources()
			})

			for _, tc := range []struct {
				method string
				path   string
				auth   bool
				status int
				body   string
			}{
				{http.MethodGet, "/", false, rootStatus, rootBody},
				{http.MethodGet, "/projects/p-1", false, rootStatus, rootBody},
				{http.MethodPost, "/", false, http.StatusNotFound, "not_found"},
				{http.MethodGet, "/healthz", false, http.StatusOK, `"status":"ok"`},
				{http.MethodHead, "/healthz", false, http.StatusMethodNotAllowed, ""},
				{http.MethodGet, "/api/v1/projects?limit=1", true, http.StatusOK, `"next_cursor":null`},
				{http.MethodGet, "/api/v1/unknown-resource", false, http.StatusUnauthorized, `"code":"unauthorized"`},
				{http.MethodGet, "/api/v1/unknown-resource", true, http.StatusNotFound, `"code":"not_found"`},
				{http.MethodHead, "/api/v1/projects", true, http.StatusMethodNotAllowed, ""},
				{http.MethodOptions, "/api/v1/projects", false, http.StatusUnauthorized, `"code":"unauthorized"`},
				{http.MethodGet, "/api/v2/unknown-resource", false, http.StatusNotFound, `"code":"not_found"`},
			} {
				req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.path, nil)
				req.Header.Set("Origin", "https://other.example")
				if tc.auth {
					req.Header.Set("Authorization", "Bearer "+token)
				}
				rec := httptest.NewRecorder()
				application.echo.ServeHTTP(rec, req)
				if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.body) {
					t.Errorf("%s %s = %d %q, want %d containing %q", tc.method, tc.path, rec.Code, rec.Body, tc.status, tc.body)
				}
				if tc.method == http.MethodHead && rec.Body.Len() != 0 {
					t.Errorf("HEAD %s returned a body", tc.path)
				}
				if rec.Header().Get("Access-Control-Allow-Origin") != "" {
					t.Errorf("%s %s returned a CORS header", tc.method, tc.path)
				}
			}
		})
	}
}
