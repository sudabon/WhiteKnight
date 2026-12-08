package webui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
)

const testIndex = "<!doctype html><title>WhiteKnight</title>"
const testScript = "export const ready = true;"

func webFixture(t *testing.T) *os.Root {
	t.Helper()
	parent := t.TempDir()
	dist := filepath.Join(parent, "dist")
	if err := os.MkdirAll(filepath.Join(dist, "assets"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"dist/index.html":        testIndex,
		"dist/assets/app-abc.js": testScript,
		"dist/robots.txt":        "User-agent: *",
		"outside.txt":            "outside fixture",
	} {
		if err := os.WriteFile(filepath.Join(parent, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("../outside.txt", filepath.Join(dist, "linked.txt")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dist)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}

func TestHandler(t *testing.T) {
	e := echo.New()
	handle := Handler(webFixture(t))
	e.GET("/*", handle)
	e.HEAD("/*", handle)

	for _, tc := range []struct {
		method string
		target string
		status int
		body   string
	}{
		{http.MethodGet, "/projects/x/candidates", http.StatusOK, testIndex},
		{http.MethodGet, "/assets/app-abc.js", http.StatusOK, testScript},
		{http.MethodGet, "/assets/", http.StatusOK, testIndex},
		{http.MethodHead, "/assets/app-abc.js", http.StatusOK, ""},
		{http.MethodHead, "/projects/x/candidates", http.StatusOK, ""},
		{http.MethodGet, "/../outside.txt", http.StatusOK, testIndex},
		{http.MethodGet, "/%2e%2e/outside.txt", http.StatusOK, testIndex},
		{http.MethodGet, "/%2e%2e%2foutside.txt", http.StatusOK, testIndex},
		{http.MethodGet, "/linked.txt", http.StatusOK, testIndex},
		{http.MethodGet, "/api/v2/x", http.StatusNotFound, ""},
		{http.MethodGet, "/api%2fv2/x", http.StatusNotFound, ""},
		{http.MethodGet, "/healthz", http.StatusNotFound, ""},
	} {
		t.Run(tc.method+" "+tc.target, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(t.Context(), tc.method, tc.target, nil)
			e.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d; body = %q", rec.Code, tc.status, rec.Body.String())
			}
			if tc.status == http.StatusOK && rec.Body.String() != tc.body {
				t.Errorf("body = %q, want %q", rec.Body.String(), tc.body)
			}
			if tc.status == http.StatusNotFound && strings.Contains(rec.Body.String(), testIndex) {
				t.Errorf("reserved path returned index.html")
			}
		})
	}
}

func TestSecurityHeaders(t *testing.T) {
	e := echo.New()
	e.GET("/*", Handler(webFixture(t)))
	for target, cacheControl := range map[string]string{
		"/":                  "no-store",
		"/index.html":        "no-store",
		"/assets/missing.js": "no-store",
		"/assets/app-abc.js": "public, max-age=31536000, immutable",
		"/robots.txt":        "no-cache",
	} {
		t.Run(target, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
			req.Header.Set("Origin", "https://other.example")
			e.ServeHTTP(rec, req)
			headers := rec.Header()
			for name, want := range map[string]string{
				"Cache-Control":               cacheControl,
				"X-Content-Type-Options":      "nosniff",
				"Referrer-Policy":             "no-referrer",
				"X-Frame-Options":             "DENY",
				"Access-Control-Allow-Origin": "",
			} {
				if got := headers.Get(name); got != want {
					t.Errorf("%s = %q, want %q", name, got, want)
				}
			}
			directives := make(map[string]string)
			for d := range strings.SplitSeq(headers.Get("Content-Security-Policy"), ";") {
				name, value, _ := strings.Cut(strings.TrimSpace(d), " ")
				directives[name] = value
			}
			for name, want := range map[string]string{
				"default-src":     "'none'",
				"script-src":      "'self'",
				"connect-src":     "'self'",
				"frame-ancestors": "'none'",
				"object-src":      "'none'",
				"base-uri":        "'none'",
				"form-action":     "'none'",
				"style-src":       "'self' 'unsafe-inline'",
				"img-src":         "'self' data:",
				"font-src":        "'self'",
				"manifest-src":    "'self'",
			} {
				if got := directives[name]; got != want {
					t.Errorf("CSP %s = %q, want %q", name, got, want)
				}
			}
			if !strings.Contains(headers.Get("Content-Type"), "html") && cacheControl == "no-store" {
				t.Errorf("index.html Content-Type = %q", headers.Get("Content-Type"))
			}
		})
	}
}
