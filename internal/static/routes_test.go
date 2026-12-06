package static_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/static"
	"github.com/sudabon/whiteknight/internal/static/statictest"
	"github.com/sudabon/whiteknight/internal/tools/semgrep"
)

func TestBuiltinRulesValidate(t *testing.T) {
	if err := statictest.ValidateBuiltinWithSemgrep(t); err != nil {
		t.Fatalf("ValidateBuiltinWithSemgrep failed: %v", err)
	}
}

func TestExtractRoutes(t *testing.T) {
	bin := statictest.RequireSemgrep(t)

	compiled, err := static.CompileBuiltinAndProviders(nil)
	if err != nil {
		t.Fatalf("compile builtin rules: %v", err)
	}
	cfg := config.DefaultStaticAnalysis()
	cfg.SemgrepPath = bin
	runner := semgrep.NewRunner(cfg, semgrep.NoopAuditor{})
	analyzer := static.NewAnalyzer(cfg, runner, compiled)

	type wantRoute struct {
		framework string
		method    string
		rawPath   string
		handler   string
	}

	cases := []struct {
		name string
		dir  string
		want []wantRoute
	}{
		{
			name: "echo",
			dir:  filepath.Join("testdata", "routes", "echo"),
			want: []wantRoute{
				{framework: "echo", method: "GET", rawPath: "/api/v1/orders/:id", handler: "getOrder"},
				{framework: "echo", method: "*", rawPath: "/ping", handler: "ping"},
			},
		},
		{
			name: "nethttp",
			dir:  filepath.Join("testdata", "routes", "nethttp"),
			want: []wantRoute{
				{framework: "net/http", method: "GET", rawPath: "/orders/{id}", handler: "getOrder"},
				{framework: "net/http", method: "POST", rawPath: "/orders", handler: "createOrder"},
				{framework: "net/http", method: "*", rawPath: "/healthz", handler: "healthz"},
				{framework: "net/http", method: "GET", rawPath: "/", handler: "rootHandler"},
			},
		},
		{
			name: "express",
			dir:  filepath.Join("testdata", "routes", "express"),
			want: []wantRoute{
				{framework: "express", method: "GET", rawPath: "/api/orders/:id", handler: "getOrder"},
				{framework: "express", method: "POST", rawPath: "/api/orders/:id", handler: "updateOrder"},
				{framework: "express", method: "GET", rawPath: "/healthz", handler: "healthz"},
				{framework: "express", method: "*", rawPath: "/fallback", handler: "healthz"},
			},
		},
		{
			name: "fastapi",
			dir:  filepath.Join("testdata", "routes", "fastapi"),
			want: []wantRoute{
				{framework: "fastapi", method: "GET", rawPath: "/api/v1/orders/{order_id}", handler: "get_order"},
				{framework: "fastapi", method: "POST", rawPath: "/items", handler: "create_item"},
			},
		},
		{
			name: "flask",
			dir:  filepath.Join("testdata", "routes", "flask"),
			want: []wantRoute{
				{framework: "flask", method: "GET", rawPath: "/api/orders/<int:order_id>", handler: "get_order"},
				{framework: "flask", method: "POST", rawPath: "/api/orders/batch", handler: "batch_orders"},
				{framework: "flask", method: "PUT", rawPath: "/api/orders/batch", handler: "batch_orders"},
				{framework: "flask", method: "GET", rawPath: "/healthz", handler: "healthz"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := analyzer.Analyze(t.Context(), uuid.New(), tc.dir, nil)
			if err != nil {
				t.Fatalf("Analyze(%s): %v", tc.name, err)
			}
			var got []wantRoute
			for _, rt := range res.Routes {
				got = append(got, wantRoute{
					framework: rt.Framework,
					method:    rt.Method,
					rawPath:   rt.RawPath,
					handler:   rt.HandlerRef,
				})
			}
			for _, w := range tc.want {
				if !slices.Contains(got, w) {
					t.Errorf("missing expected route %+v\ngot routes: %+v\nwarnings: %+v", w, got, res.Warnings)
				}
			}
		})
	}
}

func TestDecodeLiteral(t *testing.T) {
	cases := []struct {
		lang string
		raw  string
		want string
		ok   bool
	}{
		{"go", `"/orders/:id"`, "/orders/:id", true},
		{"go", "`/orders/:id`", "/orders/:id", true},
		{"go", `base + "/orders"`, "", false},
		{"go", `"/a" + "/b"`, "", false},
		{"js", `'/orders/:id'`, "/orders/:id", true},
		{"js", `"/orders/:id"`, "/orders/:id", true},
		{"js", "`/orders/:id`", "/orders/:id", true},
		{"js", "`/orders/${id}`", "", false},
		{"js", `'/a' + '/b'`, "", false},
		{"js", `/orders\/\d+/`, "", false},
		{"python", `"/orders/{id}"`, "/orders/{id}", true},
		{"python", `'/orders/<int:id>'`, "/orders/<int:id>", true},
		{"python", `r"/orders/{id}"`, "/orders/{id}", true},
		{"python", `f"/orders/{prefix}"`, "", false},
		{"python", `F"/orders/{prefix}"`, "", false},
		{"python", `base + "/orders"`, "", false},
	}
	for _, tc := range cases {
		got, ok := static.DecodeStringLiteral(tc.lang, tc.raw)
		if ok != tc.ok || got != tc.want {
			t.Errorf("DecodeStringLiteral(%q, %q) = (%q, %t), want (%q, %t)", tc.lang, tc.raw, got, ok, tc.want, tc.ok)
		}
	}
}

func TestResolvePrefixes(t *testing.T) {
	resolver := static.NewPrefixResolver(
		[]static.PrefixDecl{
			{File: "main.go", Scope: "setup:1", Var: "api", Parent: "e", Prefix: "/api", Valid: true},
			{File: "main.go", Scope: "setup:1", Var: "v1", Parent: "api", Prefix: "/v1", Valid: true},
			// Cycle: cycA -> cycB -> cycA
			{File: "main.go", Scope: "setup:1", Var: "cycA", Parent: "cycB", Prefix: "/a", Valid: true},
			{File: "main.go", Scope: "setup:1", Var: "cycB", Parent: "cycA", Prefix: "/b", Valid: true},
			// Dynamic invalid prefix
			{File: "main.go", Scope: "setup:1", Var: "dyn", Parent: "e", Valid: false},
		},
		[]static.MountDecl{
			{File: "app.py", Scope: "", Recv: "app", Router: "orders_bp", Prefix: "/svc", HasPrefix: true, Valid: true},
		},
	)

	if got, ok := resolver.Resolve("main.go", "setup:1", "v1"); !ok || got != "/api/v1" {
		t.Errorf("Resolve(v1) = (%q, %t), want (/api/v1, true)", got, ok)
	}
	if _, ok := resolver.Resolve("main.go", "setup:1", "cycA"); !ok {
		t.Errorf("Resolve(cycA) should terminate cleanly without error")
	}
	if _, ok := resolver.Resolve("main.go", "setup:1", "dyn"); ok {
		t.Errorf("Resolve(dyn) should return ok=false for dynamic prefix")
	}
	if got, ok := resolver.Resolve("app.py", "", "orders_bp"); !ok || got != "/svc" {
		t.Errorf("Resolve(orders_bp) = (%q, %t), want (/svc, true)", got, ok)
	}
}

func TestUnsupportedRoutePattern(t *testing.T) {
	bin := statictest.RequireSemgrep(t)

	dir := t.TempDir()
	// Go: concatenation, wildcard, net/http subtree & host-scoped pattern.
	goSrc := `package main
import "net/http"
func reg(e interface{ GET(string, func()) }, mux *http.ServeMux, base string) {
	e.GET(base+"/orders/:id", h)
	e.GET("/files/*", h)
	mux.HandleFunc("/static/", h)
	mux.HandleFunc("example.com/orders", h)
}
func h() {}
`
	// JS: regex literal, template interpolation, optional :id?
	jsSrc := `import express from 'express';
const app = express();
const base = '/v1';
app.get(/orders\/\d+/, h);
app.get(` + "`${base}/orders`" + `, h);
app.get('/orders/:id?', h);
function h() {}
`
	// Python: f-string path
	pySrc := `from fastapi import FastAPI
app = FastAPI()
prefix = "v1"
@app.get(f"/{prefix}/orders")
def get_orders():
    return []
`
	for name, content := range map[string]string{
		"main.go": goSrc,
		"app.ts":  jsSrc,
		"app.py":  pySrc,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	compiled, err := static.CompileBuiltinAndProviders(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultStaticAnalysis()
	cfg.SemgrepPath = bin
	analyzer := static.NewAnalyzer(cfg, semgrep.NewRunner(cfg, semgrep.NoopAuditor{}), compiled)

	res, err := analyzer.Analyze(t.Context(), uuid.New(), dir, nil)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(res.Routes) != 0 {
		t.Errorf("expected 0 supported routes, got %+v", res.Routes)
	}

	var unsupported []static.Warning
	for _, w := range res.Warnings {
		if w.Code == static.WarnUnsupportedRoutePattern {
			unsupported = append(unsupported, w)
		}
	}
	// Expect at least 7 unsupported_route_pattern warnings (4 in Go + 2-3 in JS + 1 in Python).
	byFile := map[string]int{}
	for _, w := range unsupported {
		byFile[w.File]++
	}
	if byFile["main.go"] < 4 || byFile["app.ts"] < 2 || byFile["app.py"] < 1 {
		t.Errorf("expected unsupported_route_pattern warnings across all files, got counts=%v warnings=%+v", byFile, unsupported)
	}
}
