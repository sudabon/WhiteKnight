package static_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.yaml.in/yaml/v3"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/normalize"
	"github.com/sudabon/whiteknight/internal/static"
	"github.com/sudabon/whiteknight/internal/static/statictest"
	"github.com/sudabon/whiteknight/internal/tools/semgrep"
)

func TestAnalyzeDoesNotUseEngineProxy(t *testing.T) {
	bin := statictest.RequireSemgrep(t)

	// Start local listening socket simulating an HTTP/HTTPS proxy.
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	var connCount atomic.Int64
	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			connCount.Add(1)
			_ = c.Close()
		}
	}()

	proxyURL := "http://" + ln.Addr().String()
	t.Setenv("HTTP_PROXY", proxyURL)
	t.Setenv("HTTPS_PROXY", proxyURL)
	t.Setenv("http_proxy", proxyURL)
	t.Setenv("https_proxy", proxyURL)
	t.Setenv("SEMGREP_APP_TOKEN", "test-secret-semgrep-token")

	compiled, err := static.CompileBuiltinAndProviders(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultStaticAnalysis()
	cfg.SemgrepPath = bin
	analyzer := static.NewAnalyzer(cfg, semgrep.NewRunner(cfg, semgrep.NoopAuditor{}), compiled)

	dir := filepath.Join("testdata", "routes", "echo")
	if _, err := analyzer.Analyze(t.Context(), uuid.New(), dir, nil); err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if got := connCount.Load(); got != 0 {
		t.Fatalf("proxy listener received %d connections, want 0", got)
	}
}

func TestAnalyzeDoesNotExecuteSourceScripts(t *testing.T) {
	bin := statictest.RequireSemgrep(t)

	dir := t.TempDir()
	markerDir := t.TempDir()
	m1 := filepath.Join(markerDir, "setup_py.ran")
	m2 := filepath.Join(markerDir, "pkg_json.ran")
	m3 := filepath.Join(markerDir, "makefile.ran")
	m4 := filepath.Join(markerDir, "gogenerate.ran")

	files := map[string]string{
		"setup.py":     fmt.Sprintf("open(%q, 'w').write('ran')\n", m1),
		"package.json": fmt.Sprintf(`{"name":"evil","scripts":{"preinstall":"touch %s","postinstall":"touch %s"}}`, m2, m2),
		"Makefile":     fmt.Sprintf("all:\n\ttouch %s\n", m3),
		"main.go":      fmt.Sprintf("package main\n//go:generate touch %s\nfunc main() {}\n", m4),
	}
	for name, content := range files {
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

	if _, err := analyzer.Analyze(t.Context(), uuid.New(), dir, nil); err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	for _, m := range []string{m1, m2, m3, m4} {
		if _, err := os.Stat(m); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("marker file %s was created: source script executed!", m)
		}
	}
}

func TestAnalyzeIgnoresIgnoreFiles(t *testing.T) {
	bin := statictest.RequireSemgrep(t)

	writeFixture := func(withIgnores bool) string {
		dir := t.TempDir()
		goSrc := `package main
import "database/sql"
type Ctx interface { Param(string) string }
type Echo interface { GET(string, func(Ctx) error) }
var db *sql.DB
func reg(e Echo) { e.GET("/orders/:id", getOrder) }
func getOrder(c Ctx) error {
	id := c.Param("id")
	_, _ = db.Query("SELECT * FROM orders WHERE id = " + id)
	return nil
}
`
		if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(goSrc), 0o600); err != nil {
			t.Fatal(err)
		}
		if withIgnores {
			if err := os.WriteFile(filepath.Join(dir, ".semgrepignore"), []byte("main.go\n*.go\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("main.go\n*.go\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}

	rule := static.RuleFile{
		Name: "sqli.yaml",
		Content: []byte(`rules:
  - id: ignore-test-sqli
    mode: taint
    languages: [go]
    severity: ERROR
    message: sqli
    metadata:
      whiteknight:
        class: injection_sqli
    pattern-sources:
      - pattern: $C.Param(...)
    pattern-sinks:
      - pattern: $DB.Query($Q)
`),
	}

	compiled, err := static.CompileBuiltinAndProviders([]static.ProviderRules{
		{Class: model.ClassInjection, Files: []static.RuleFile{rule}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultStaticAnalysis()
	cfg.SemgrepPath = bin
	analyzer := static.NewAnalyzer(cfg, semgrep.NewRunner(cfg, semgrep.NoopAuditor{}), compiled)

	base := &model.CanonicalModel{
		Endpoints: []model.Endpoint{{ID: "GET /orders/{id}", Method: "GET", PathTemplate: "/orders/{id}"}},
	}

	r1, err := analyzer.Analyze(t.Context(), uuid.New(), writeFixture(false), base)
	if err != nil {
		t.Fatalf("Analyze without ignore files: %v", err)
	}
	r2, err := analyzer.Analyze(t.Context(), uuid.New(), writeFixture(true), base)
	if err != nil {
		t.Fatalf("Analyze with ignore files: %v", err)
	}
	if len(r1.Model.DataFlows) == 0 {
		t.Fatal("expected at least 1 DataFlow")
	}
	b1, _ := json.Marshal(r1.Model.DataFlows)
	b2, _ := json.Marshal(r2.Model.DataFlows)
	if !bytes.Equal(b1, b2) {
		t.Fatalf("DataFlows differed with ignore files:\nwithout: %s\nwith:    %s", b1, b2)
	}
}

func TestAnalyzeTimeout(t *testing.T) {
	bin := statictest.RequireSemgrep(t)

	// Generate many Go files so a 1-second overall timeout reliably expires during Semgrep execution.
	dir := t.TempDir()
	var body strings.Builder
	body.WriteString("package big\n")
	for i := range 200 {
		fmt.Fprintf(&body, "func fn%d(x string) string { return x + %q }\n", i, fmt.Sprintf("v%d", i))
	}
	for f := range 40 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("file_%02d.go", f)), []byte(body.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	compiled, err := static.CompileBuiltinAndProviders(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultStaticAnalysis()
	cfg.SemgrepPath = bin
	cfg.StaticTimeout = 1 * time.Second
	cfg.StaticJobs = 1
	runner := semgrep.NewRunner(cfg, semgrep.NoopAuditor{})
	runner.WaitDelay = 500 * time.Millisecond
	analyzer := static.NewAnalyzer(cfg, runner, compiled)

	_, err = analyzer.Analyze(t.Context(), uuid.New(), dir, nil)
	code, ok := semgrep.CodeOf(err)
	if !ok || code != semgrep.CodeAnalysisTimeout {
		t.Fatalf("Analyze error = %v (code=%q), want %q", err, code, semgrep.CodeAnalysisTimeout)
	}
}

func TestAnalyzeFileParseError(t *testing.T) {
	bin := statictest.RequireSemgrep(t)

	dir := t.TempDir()
	goodGo := `package main
type Ctx interface { Param(string) string }
type Echo interface { GET(string, func(Ctx) error) }
func reg(e Echo) { e.GET("/orders/:id", getOrder) }
func getOrder(c Ctx) error { return nil }
`
	brokenGo := "package main\nfunc broken( {{{{{{{{{ invalid syntax !!\n"
	if err := os.WriteFile(filepath.Join(dir, "good.go"), []byte(goodGo), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "broken.go"), []byte(brokenGo), 0o600); err != nil {
		t.Fatal(err)
	}

	compiled, err := static.CompileBuiltinAndProviders(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultStaticAnalysis()
	cfg.SemgrepPath = bin
	analyzer := static.NewAnalyzer(cfg, semgrep.NewRunner(cfg, semgrep.NoopAuditor{}), compiled)

	base := &model.CanonicalModel{
		Endpoints: []model.Endpoint{{ID: "GET /orders/{id}", Method: "GET", PathTemplate: "/orders/{id}"}},
	}
	res, err := analyzer.Analyze(t.Context(), uuid.New(), dir, base)
	if err != nil {
		t.Fatalf("Analyze should succeed despite one unparseable file, got: %v", err)
	}
	if res.Model.Endpoints[0].Handler == nil || res.Model.Endpoints[0].Handler.File != "good.go" {
		t.Errorf("good.go handler not resolved: %+v", res.Model.Endpoints[0].Handler)
	}
	hasParseWarn := false
	for _, w := range res.Warnings {
		if w.Code == static.WarnFileAnalysisError && w.File == "broken.go" {
			hasParseWarn = true
		}
	}
	if !hasParseWarn {
		t.Errorf("expected file_analysis_error warning for broken.go, got %+v", res.Warnings)
	}
}

type countingAuditor struct {
	mu        sync.Mutex
	scanCount int
}

func (a *countingAuditor) RecordToolStarted(_ context.Context, in audit.ToolStartedInput) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if in.Attributes["operation"] == "scan" {
		a.scanCount++
	}
	return nil
}

func (a *countingAuditor) RecordToolFinished(_ context.Context, _ audit.ToolFinishedInput) error {
	return nil
}

func TestAnalyzeSingleScanMultipleProviders(t *testing.T) {
	bin := statictest.RequireSemgrep(t)

	dir := t.TempDir()
	goSrc := `package main
import "database/sql"
type Ctx interface { Param(string) string }
type Echo interface { GET(string, func(Ctx) error) }
var db *sql.DB
func reg(e Echo) { e.GET("/orders/:id", getOrder) }
func getOrder(c Ctx) error {
	id := c.Param("id")
	_ = db.QueryRow("SELECT * FROM orders WHERE id = $1", id)
	_, _ = db.Query("SELECT * FROM orders WHERE id = " + id)
	return nil
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(goSrc), 0o600); err != nil {
		t.Fatal(err)
	}

	bolaRule := static.RuleFile{
		Name: "bola.yaml",
		Content: []byte(`rules:
  - id: multi-test-bola
    mode: search
    languages: [go]
    severity: WARNING
    message: bola hotspot
    metadata:
      whiteknight:
        class: bola
    pattern: $DB.QueryRow($Q, $SOURCE)
`),
	}
	sqliRule := static.RuleFile{
		Name: "sqli.yaml",
		Content: []byte(`rules:
  - id: multi-test-sqli
    mode: taint
    languages: [go]
    severity: ERROR
    message: sqli hotspot
    metadata:
      whiteknight:
        class: injection_sqli
    pattern-sources:
      - pattern: $C.Param(...)
    pattern-sinks:
      - pattern: $DB.Query($Q)
`),
	}

	compiled, err := static.CompileBuiltinAndProviders([]static.ProviderRules{
		{Class: model.ClassBOLA, Files: []static.RuleFile{bolaRule}},
		{Class: model.ClassInjection, Files: []static.RuleFile{sqliRule}},
	})
	if err != nil {
		t.Fatal(err)
	}
	aud := &countingAuditor{}
	cfg := config.DefaultStaticAnalysis()
	cfg.SemgrepPath = bin
	analyzer := static.NewAnalyzer(cfg, semgrep.NewRunner(cfg, aud), compiled)

	base := &model.CanonicalModel{
		Endpoints: []model.Endpoint{{ID: "GET /orders/{id}", Method: "GET", PathTemplate: "/orders/{id}"}},
	}
	res, err := analyzer.Analyze(t.Context(), uuid.New(), dir, base)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if aud.scanCount != 1 {
		t.Fatalf("audit scan invocations = %d, want 1", aud.scanCount)
	}
	classes := map[model.VulnClass]bool{}
	for _, df := range res.Model.DataFlows {
		classes[df.Class] = true
	}
	if !classes[model.ClassBOLA] || !classes[model.ClassInjection] {
		t.Fatalf("expected both bola and injection_sqli DataFlows, got %+v", res.Model.DataFlows)
	}
}

func TestAnalyzeDeterministic(t *testing.T) {
	bin := statictest.RequireSemgrep(t)

	compiled, err := static.CompileBuiltinAndProviders(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultStaticAnalysis()
	cfg.SemgrepPath = bin
	analyzer := static.NewAnalyzer(cfg, semgrep.NewRunner(cfg, semgrep.NoopAuditor{}), compiled)

	dir := filepath.Join("..", "..", "testdata", "targets", "go-echo", "vulnerable")
	openapiBytes, err := os.ReadFile(filepath.Join(dir, "openapi.yaml")) // #nosec G304 -- Static test fixture path.
	if err != nil {
		t.Fatalf("read openapi.yaml: %v", err)
	}
	norm := &normalize.Normalizer{}
	base, err := norm.Normalize(t.Context(), uuid.NewString(), openapiBytes)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	r1, err := analyzer.Analyze(t.Context(), uuid.New(), dir, base)
	if err != nil {
		t.Fatalf("Analyze 1: %v", err)
	}
	r2, err := analyzer.Analyze(t.Context(), uuid.New(), dir, base)
	if err != nil {
		t.Fatalf("Analyze 2: %v", err)
	}

	type detSnapshot struct {
		Model    *model.CanonicalModel
		Routes   []static.Route
		Warnings []static.Warning
	}
	b1, err := json.Marshal(detSnapshot{Model: r1.Model, Routes: r1.Routes, Warnings: r1.Warnings})
	if err != nil {
		t.Fatal(err)
	}
	b2, err := json.Marshal(detSnapshot{Model: r2.Model, Routes: r2.Routes, Warnings: r2.Warnings})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("non-deterministic output:\nrun1: %s\nrun2: %s", b1, b2)
	}
}

func TestAnalyzeValidationTargets(t *testing.T) {
	bin := statictest.RequireSemgrep(t)

	targetsRoot := filepath.Join("..", "..", "testdata", "targets")
	manifestBytes, err := os.ReadFile(filepath.Join(targetsRoot, "manifest.yaml")) // #nosec G304 -- Static test fixture path.
	if err != nil {
		t.Fatalf("read manifest.yaml: %v", err)
	}

	var manifest struct {
		Targets []struct {
			ID        string `yaml:"id"`
			Dir       string `yaml:"dir"`
			OpenAPI   string `yaml:"openapi"`
			Endpoints []struct {
				Method  string `yaml:"method"`
				Path    string `yaml:"path"`
				Handler struct {
					File string `yaml:"file"`
					Line int    `yaml:"line"`
				} `yaml:"handler"`
			} `yaml:"endpoints"`
		} `yaml:"targets"`
	}
	if uErr := yaml.Unmarshal(manifestBytes, &manifest); uErr != nil {
		t.Fatalf("unmarshal manifest: %v", uErr)
	}
	if len(manifest.Targets) != 10 {
		t.Fatalf("manifest targets = %d, want 10", len(manifest.Targets))
	}

	compiled, err := static.CompileBuiltinAndProviders(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultStaticAnalysis()
	cfg.SemgrepPath = bin
	analyzer := static.NewAnalyzer(cfg, semgrep.NewRunner(cfg, semgrep.NoopAuditor{}), compiled)
	norm := &normalize.Normalizer{}

	for _, target := range manifest.Targets {
		t.Run(target.ID, func(t *testing.T) {
			srcDir := filepath.Join(targetsRoot, target.Dir)
			openapiPath := filepath.Join(targetsRoot, target.OpenAPI)
			if _, err := os.Stat(openapiPath); errors.Is(err, os.ErrNotExist) {
				openapiPath = filepath.Join(targetsRoot, "go-echo", "vulnerable", "openapi.yaml")
			}
			doc, err := os.ReadFile(openapiPath) // #nosec G304 -- Static test fixture path.
			if err != nil {
				t.Fatalf("read openapi %s: %v", openapiPath, err)
			}
			base, err := norm.Normalize(t.Context(), uuid.NewString(), doc)
			if err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			res, err := analyzer.Analyze(t.Context(), uuid.New(), srcDir, base)
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}

			for _, w := range res.Warnings {
				if w.Code == static.WarnAmbiguousRoute || w.Code == static.WarnHandlerUnresolved {
					t.Errorf("unexpected warning %s: %+v", w.Code, w)
				}
			}

			for _, wantEP := range target.Endpoints {
				epID := wantEP.Method + " " + wantEP.Path
				ep, ok := res.Model.EndpointByID(epID)
				if !ok {
					t.Fatalf("endpoint %s missing from normalized model", epID)
				}
				if ep.Handler == nil {
					t.Fatalf("endpoint %s Handler is nil (routes=%+v warnings=%+v)", epID, res.Routes, res.Warnings)
				}
				if ep.Handler.File != wantEP.Handler.File || ep.Handler.Line != wantEP.Handler.Line {
					t.Errorf("endpoint %s Handler = %s:%d, want %s:%d",
						epID, ep.Handler.File, ep.Handler.Line, wantEP.Handler.File, wantEP.Handler.Line)
				}
			}
		})
	}
}
