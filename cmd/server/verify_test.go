package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestRoutes_Verify(t *testing.T) {
	_, dbURL := testSuite.NewDB(t)
	token := "verify-wiring-token-0123456789abcdefghijklmnop"
	opsPath, _ := writeOperatorsFile(t, "op-1", token)
	env := map[string]string{
		"WK_HTTP_ADDR":          "127.0.0.1:0",
		"WK_DATABASE_URL":       dbURL,
		"WK_OPERATORS_FILE":     opsPath,
		"WK_KEKS":               "k1:" + makeTestKEKB64(23),
		"WK_ACTIVE_KEK_ID":      "k1",
		"WK_BLOB_DIR":           t.TempDir(),
		"WK_INTAKE_SOURCES_DIR": t.TempDir(),
	}

	application, err := bootApp(t.Context(), lookupFromMap(env), io.Discard, bootOptions{})
	if err != nil {
		t.Fatalf("bootApp: %v", err)
	}
	t.Cleanup(func() {
		_ = application.listener.Close()
		application.shutdownResources()
	})

	if application.verifyRepo == nil || application.verifyJob == nil {
		t.Fatal("verifyRepo and verifyJob must be initialized on boot")
	}

	pid := uuid.NewString()
	fid := uuid.NewString()
	routes := []struct {
		method string
		path   string
	}{
		{method: http.MethodPost, path: "/api/v1/projects/" + pid + "/verify"},
		{method: http.MethodGet, path: "/api/v1/projects/" + pid + "/findings"},
		{method: http.MethodGet, path: "/api/v1/projects/" + pid + "/findings/" + fid},
	}

	// 1. Unauthenticated requests must be rejected with 401 (routes are in authenticated group).
	for _, rt := range routes {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), rt.method, rt.path, strings.NewReader(""))
		application.echo.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth %s %s = %d, want 401", rt.method, rt.path, rec.Code)
		}
	}

	// 2. Authenticated requests to unknown project must return 404 (routes mounted properly).
	for _, rt := range routes {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(t.Context(), rt.method, rt.path, strings.NewReader(""))
		req.Header.Set("Authorization", "Bearer "+token)
		application.echo.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("auth unknown %s %s = %d %s, want 404", rt.method, rt.path, rec.Code, rec.Body.String())
		}
	}
}
