package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/investigation"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/static"
	"github.com/sudabon/whiteknight/internal/static/statictest"
)

type invalidRuleCheck struct{ checks.Check }

func (invalidRuleCheck) Class() model.VulnClass { return model.ClassBOLA }
func (invalidRuleCheck) Destructive() bool      { return false }
func (invalidRuleCheck) StaticRules() []static.RuleFile {
	return []static.RuleFile{{
		Name: "bad.yaml",
		Content: []byte(`rules:
  - id: bad-class-mismatch
    languages: [go]
    severity: ERROR
    message: mismatch
    metadata:
      whiteknight:
        class: injection_sqli
    pattern: foo()
`),
	}}
}

func TestServerStartupFailsOnInvalidRules(t *testing.T) {
	lookup := func(string) (string, bool) {
		t.Fatal("static rule validation must fail before loading config or opening ports")
		return "", false
	}
	application, err := bootApp(t.Context(), lookup, io.Discard, bootOptions{
		checks: []checks.Check{invalidRuleCheck{}},
	})
	if application != nil || err == nil {
		t.Fatalf("bootApp = (%v, %v), want startup failure on invalid rules", application, err)
	}
	if !strings.Contains(err.Error(), "bad-class-mismatch") || !strings.Contains(err.Error(), "bola") {
		t.Errorf("startup error = %q, want rule id and class", err.Error())
	}
}

func TestServerRegistersInvestigateRoute(t *testing.T) {
	_, dbURL := testSuite.NewDB(t)
	token := "investigate-route-token-0123456789abcdefghijkl"
	opsPath, _ := writeOperatorsFile(t, "op-1", token)
	env := map[string]string{
		"WK_HTTP_ADDR":          "127.0.0.1:0",
		"WK_DATABASE_URL":       dbURL,
		"WK_OPERATORS_FILE":     opsPath,
		"WK_KEKS":               "k1:" + makeTestKEKB64(11),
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

	// Unauthenticated -> 401.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/projects/"+uuid.NewString()+"/investigate", nil)
	rec := httptest.NewRecorder()
	application.echo.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth investigate = %d, want 401", rec.Code)
	}

	// Authenticated unknown project -> 404 (not 405, proving route is registered).
	req = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/projects/"+uuid.NewString()+"/investigate", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	application.echo.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("auth unknown project = %d %s, want 404", rec.Code, rec.Body.String())
	}
}

// --- Section 8 End-to-End Acceptance Helpers & Tests ---

type e2eSQLiCheck struct {
	mu           sync.Mutex
	proposeModel *model.CanonicalModel
}

func (c *e2eSQLiCheck) Class() model.VulnClass { return model.ClassInjection }
func (c *e2eSQLiCheck) Destructive() bool      { return false }
func (c *e2eSQLiCheck) StaticRules() []static.RuleFile {
	return []static.RuleFile{{
		Name: "e2e_sqli.yaml",
		Content: []byte(`rules:
  - id: e2e-go-sqli-query
    mode: taint
    languages: [go]
    severity: ERROR
    message: SQL query concatenation from query parameter
    metadata:
      whiteknight:
        class: injection_sqli
        sink_kind: sql_query
    pattern-sources:
      - pattern: $C.QueryParam(...)
    pattern-sinks:
      - pattern: $DB.QueryContext($CTX, $Q, ...)
`),
	}}
}

func (c *e2eSQLiCheck) Propose(_ context.Context, m *model.CanonicalModel) ([]checks.Candidate, error) {
	c.mu.Lock()
	c.proposeModel = m
	c.mu.Unlock()

	var out []checks.Candidate
	for _, df := range m.DataFlows {
		if df.Class != model.ClassInjection || df.EndpointID == "" {
			continue
		}
		out = append(out, checks.Candidate{
			Class:         model.ClassInjection,
			Endpoint:      model.EndpointRef{ID: df.EndpointID},
			SourceRef:     &model.SourceLocation{File: df.Sink.File, Line: df.Sink.Line},
			Discriminator: df.Source.Name,
			Rationale:     fmt.Sprintf("tainted %s param %q reaches SQL sink", df.Source.Kind, df.Source.Name),
			Tentative:     model.SeverityHigh,
			RuleIDs:       []string{df.RuleID},
		})
	}
	return out, nil
}

func (c *e2eSQLiCheck) Plan(context.Context, checks.Candidate, *checks.TargetEnv) ([]checks.PlannedRequest, error) {
	return nil, nil
}

func (c *e2eSQLiCheck) Verify(context.Context, checks.Candidate, *checks.TargetEnv, checks.Sender) (checks.Verdict, checks.Evidence, error) {
	return checks.VerdictInconclusive, checks.Evidence{}, nil
}

type recordingPostStep struct {
	mu     sync.Mutex
	called bool
	input  investigation.PostStepInput
}

func (s *recordingPostStep) Name() string { return "e2e_recorder" }
func (s *recordingPostStep) Run(_ context.Context, in investigation.PostStepInput) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.called = true
	s.input = in
	return nil
}

func zipDirectory(t *testing.T, dir string) []byte {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("open root %s: %v", dir, err)
	}
	defer func() { _ = root.Close() }()

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	err = filepath.WalkDir(dir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, rErr := filepath.Rel(dir, p)
		if rErr != nil {
			return rErr
		}
		data, rErr := root.ReadFile(rel)
		if rErr != nil {
			return rErr
		}
		w, rErr := zw.Create(filepath.ToSlash(rel))
		if rErr != nil {
			return rErr
		}
		_, rErr = w.Write(data)
		return rErr
	})
	if err != nil {
		t.Fatalf("zip dir %s: %v", dir, err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func uploadProject(t *testing.T, e http.Handler, token, startURL string, domains []string, srcZip, openAPI []byte) uuid.UUID {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)

	metaObj := map[string]any{
		"name":                    "e2e-orders",
		"start_url":               startURL,
		"allowed_api_domains":     domains,
		"allowed_internal_cidrs":  []string{},
		"rate_limit_rps":          5,
		"max_concurrency":         2,
		"request_timeout_seconds": 15,
	}
	metaBytes, _ := json.Marshal(metaObj)
	if err := mw.WriteField("metadata", string(metaBytes)); err != nil {
		t.Fatal(err)
	}
	sw, err := mw.CreateFormFile("source_zip", "source.zip")
	if err != nil {
		t.Fatal(err)
	}
	if _, wErr := sw.Write(srcZip); wErr != nil {
		t.Fatal(wErr)
	}
	ow, err := mw.CreateFormFile("openapi_yaml", "openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, wErr := ow.Write(openAPI); wErr != nil {
		t.Fatal(wErr)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/projects", &body)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/projects = %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID uuid.UUID `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	return created.ID
}

type projectStatusView struct {
	State   project.State    `json:"state"`
	Failure *project.Failure `json:"failure"`
}

func waitForProjectState(t *testing.T, e http.Handler, token string, projID uuid.UUID, timeout time.Duration) projectStatusView {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/projects/"+projID.String(), nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /projects/%s = %d %s", projID, rec.Code, rec.Body.String())
		}
		var p projectStatusView
		if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
			t.Fatal(err)
		}
		if p.State != project.StateCreated && p.State != project.StateInvestigating {
			return p
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("project %s did not leave investigating within %s", projID, timeout)
	return projectStatusView{}
}

func bootInvestigationApp(t *testing.T, extraEnv map[string]string, opts bootOptions) (*app, string) {
	t.Helper()
	_, dbURL := testSuite.NewDB(t)
	token := "e2e-operator-token-0123456789abcdefghijklmnop"
	opsPath, _ := writeOperatorsFile(t, "alice", token)
	env := map[string]string{
		"WK_HTTP_ADDR":          "127.0.0.1:0",
		"WK_DATABASE_URL":       dbURL,
		"WK_OPERATORS_FILE":     opsPath,
		"WK_KEKS":               "k1:" + makeTestKEKB64(21),
		"WK_ACTIVE_KEK_ID":      "k1",
		"WK_BLOB_DIR":           t.TempDir(),
		"WK_INTAKE_SOURCES_DIR": t.TempDir(),
	}
	for k, v := range extraEnv {
		env[k] = v
	}
	ctx, cancel := context.WithCancel(t.Context())
	application, err := bootApp(ctx, lookupFromMap(env), io.Discard, opts)
	if err != nil {
		cancel()
		t.Fatalf("bootApp: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = application.listener.Close()
		application.shutdownResources()
	})
	return application, token
}

func TestInvestigationEndToEnd(t *testing.T) {
	bin := statictest.RequireSemgrep(t)

	sqliCheck := &e2eSQLiCheck{}
	postStep := &recordingPostStep{}
	application, token := bootInvestigationApp(t, map[string]string{
		"WK_SEMGREP_PATH": bin,
	}, bootOptions{
		checks:    []checks.Check{sqliCheck},
		postSteps: []investigation.PostStep{postStep},
	})

	targetDir := filepath.Join("..", "..", "testdata", "targets", "go-echo", "vulnerable")
	srcZip := zipDirectory(t, targetDir)
	openAPI, err := os.ReadFile(filepath.Join(targetDir, "openapi.yaml")) // #nosec G304 -- Static test fixture path.
	if err != nil {
		t.Fatal(err)
	}

	projID := uploadProject(t, application.echo, token, "https://orders.example.test", []string{"orders.example.test"}, srcZip, openAPI)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/projects/"+projID.String()+"/investigate", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	application.echo.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /investigate = %d %s, want 202", rec.Code, rec.Body.String())
	}

	finalProj := waitForProjectState(t, application.echo, token, projID, 30*time.Second)
	if finalProj.State != project.StateAwaitingApproval {
		t.Fatalf("final state = %s (failure=%+v), want awaiting_approval", finalProj.State, finalProj.Failure)
	}

	// Verify candidates persisted and PostStep ran.
	cands, err := application.candidateRepo.Candidates(t.Context(), projID)
	if err != nil {
		t.Fatalf("load candidates: %v", err)
	}
	if len(cands) != 1 {
		t.Fatalf("candidates = %+v, want 1 SQLi candidate", cands)
	}
	if cands[0].Class != model.ClassInjection || cands[0].Endpoint.ID != "GET /products/search" {
		t.Errorf("unexpected candidate: %+v", cands[0])
	}
	if !postStep.called || len(postStep.input.Candidates) != 1 {
		t.Errorf("postStep called=%t cands=%d, want true & 1", postStep.called, len(postStep.input.Candidates))
	}

	// Verify saved model matches Propose input model.
	savedRes, err := application.staticRepo.Results(t.Context(), projID)
	if err != nil {
		t.Fatalf("load static results: %v", err)
	}
	if diff := cmp.Diff(sqliCheck.proposeModel, savedRes.Model); diff != "" {
		t.Errorf("saved model differs from Propose input (-propose +saved):\n%s", diff)
	}

	// Verify audit trail tool_invocation started -> finished ordering.
	events, err := application.auditStore.List(t.Context(), application.pool, audit.ListFilter{
		ProjectID: projID,
		Types:     []audit.EventType{audit.TypeToolInvocation},
		Limit:     20,
	})
	if err != nil {
		t.Fatalf("list tool_invocation audit: %v", err)
	}
	if len(events) < 4 {
		t.Fatalf("expected at least 4 tool_invocation events (version + scan start/finish), got %d", len(events))
	}
	for i := 0; i+1 < len(events); i += 2 {
		var s1, s2 map[string]any
		_ = json.Unmarshal(events[i].Summary, &s1)
		_ = json.Unmarshal(events[i+1].Summary, &s2)
		if s1["phase"] != "started" || s2["phase"] != "finished" {
			t.Errorf("audit tool_invocation pair[%d] phases = (%v, %v), want (started, finished)",
				i/2, s1["phase"], s2["phase"])
		}
	}
}

func TestInvestigationNoCandidates(t *testing.T) {
	bin := statictest.RequireSemgrep(t)

	// No checks registered -> 0 candidates -> awaiting_approval.
	application, token := bootInvestigationApp(t, map[string]string{
		"WK_SEMGREP_PATH": bin,
	}, bootOptions{
		checks: []checks.Check{},
	})

	targetDir := filepath.Join("..", "..", "testdata", "targets", "go-echo", "vulnerable")
	openAPI, err := os.ReadFile(filepath.Join(targetDir, "openapi.yaml")) // #nosec G304 -- Static test fixture path.
	if err != nil {
		t.Fatal(err)
	}
	projID := uploadProject(t, application.echo, token, "https://orders.example.test", []string{"orders.example.test"}, zipDirectory(t, targetDir), openAPI)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/projects/"+projID.String()+"/investigate", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	application.echo.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /investigate = %d %s", rec.Code, rec.Body.String())
	}

	finalProj := waitForProjectState(t, application.echo, token, projID, 30*time.Second)
	if finalProj.State != project.StateAwaitingApproval {
		t.Fatalf("final state = %s (failure=%+v), want awaiting_approval", finalProj.State, finalProj.Failure)
	}
	cands, err := application.candidateRepo.Candidates(t.Context(), projID)
	if err != nil || len(cands) != 0 {
		t.Fatalf("candidates = %+v (err=%v), want 0", cands, err)
	}
}

func TestInvestigationLLMDisabled(t *testing.T) {
	bin := statictest.RequireSemgrep(t)

	application, token := bootInvestigationApp(t, map[string]string{
		"WK_SEMGREP_PATH": bin,
		"WK_LLM_ENABLED":  "false",
	}, bootOptions{
		checks: []checks.Check{},
	})

	targetDir := filepath.Join("..", "..", "testdata", "targets", "go-echo", "vulnerable")
	openAPI, err := os.ReadFile(filepath.Join(targetDir, "openapi.yaml")) // #nosec G304 -- Static test fixture path.
	if err != nil {
		t.Fatal(err)
	}
	projID := uploadProject(t, application.echo, token, "https://orders.example.test", []string{"orders.example.test"}, zipDirectory(t, targetDir), openAPI)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/projects/"+projID.String()+"/investigate", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	application.echo.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /investigate = %d %s", rec.Code, rec.Body.String())
	}

	finalProj := waitForProjectState(t, application.echo, token, projID, 30*time.Second)
	if finalProj.State != project.StateAwaitingApproval {
		t.Fatalf("final state = %s (failure=%+v), want awaiting_approval", finalProj.State, finalProj.Failure)
	}

	var llmCount int
	if err := application.pool.QueryRow(t.Context(), `SELECT count(*) FROM llm_usage_records WHERE project_id = $1`, projID).Scan(&llmCount); err != nil || llmCount != 0 {
		t.Fatalf("llm_usage_records count = %d (err=%v), want 0", llmCount, err)
	}
}

func TestInvestigationSendsNothing(t *testing.T) {
	bin := statictest.RequireSemgrep(t)

	var hits atomic.Int64
	obsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer obsSrv.Close()

	u, err := url.Parse(obsSrv.URL)
	if err != nil {
		t.Fatal(err)
	}

	application, token := bootInvestigationApp(t, map[string]string{
		"WK_SEMGREP_PATH": bin,
	}, bootOptions{
		checks: []checks.Check{&e2eSQLiCheck{}},
	})

	targetDir := filepath.Join("..", "..", "testdata", "targets", "go-echo", "vulnerable")
	openAPI, err := os.ReadFile(filepath.Join(targetDir, "openapi.yaml")) // #nosec G304 -- Static test fixture path.
	if err != nil {
		t.Fatal(err)
	}
	projID := uploadProject(t, application.echo, token, obsSrv.URL, []string{u.Hostname()}, zipDirectory(t, targetDir), openAPI)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/projects/"+projID.String()+"/investigate", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	application.echo.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /investigate = %d %s", rec.Code, rec.Body.String())
	}

	finalProj := waitForProjectState(t, application.echo, token, projID, 30*time.Second)
	if finalProj.State != project.StateAwaitingApproval {
		t.Fatalf("final state = %s (failure=%+v), want awaiting_approval", finalProj.State, finalProj.Failure)
	}

	if got := hits.Load(); got != 0 {
		t.Fatalf("observation HTTP server received %d requests during investigation, want 0", got)
	}
	events, err := application.auditStore.List(t.Context(), application.pool, audit.ListFilter{
		ProjectID: projID,
		Types:     []audit.EventType{audit.TypeHTTPExchange},
		Limit:     10,
	})
	if err != nil {
		t.Fatalf("list http_exchange audit: %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("http_exchange audit events = %d, want 0", len(events))
	}
}

func TestInvestigationFailureReasons(t *testing.T) {
	bin := statictest.RequireSemgrep(t)

	t.Run("openapi_invalid", func(t *testing.T) {
		application, token := bootInvestigationApp(t, map[string]string{
			"WK_SEMGREP_PATH": bin,
		}, bootOptions{checks: []checks.Check{}})

		targetDir := filepath.Join("..", "..", "testdata", "targets", "go-echo", "vulnerable")
		// Valid enough for intake's header check (openapi: 3.0.3), but has 0 paths -> openapi_no_endpoints -> openapi_invalid.
		badOpenAPI := []byte("openapi: 3.0.3\ninfo:\n  title: Empty\n  version: 1.0.0\npaths: {}\n")
		projID := uploadProject(t, application.echo, token, "https://orders.example.test", []string{"orders.example.test"}, zipDirectory(t, targetDir), badOpenAPI)

		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/projects/"+projID.String()+"/investigate", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		application.echo.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("POST /investigate = %d %s", rec.Code, rec.Body.String())
		}

		finalProj := waitForProjectState(t, application.echo, token, projID, 15*time.Second)
		if finalProj.State != project.StateFailed || finalProj.Failure == nil || finalProj.Failure.Code != investigation.CodeOpenAPIInvalid {
			t.Fatalf("project = state:%s failure:%+v, want failed/openapi_invalid", finalProj.State, finalProj.Failure)
		}
	})

	t.Run("static_analysis_timeout", func(t *testing.T) {
		application, token := bootInvestigationApp(t, map[string]string{
			"WK_SEMGREP_PATH":   bin,
			"WK_STATIC_TIMEOUT": "1s",
			"WK_STATIC_JOBS":    "1",
		}, bootOptions{checks: []checks.Check{}})

		// Generate many Go files so a 1s overall timeout reliably triggers.
		bigDir := t.TempDir()
		var body strings.Builder
		body.WriteString("package big\n")
		for i := range 200 {
			fmt.Fprintf(&body, "func fn%d(x string) string { return x + %q }\n", i, fmt.Sprintf("v%d", i))
		}
		for f := range 40 {
			if err := os.WriteFile(filepath.Join(bigDir, fmt.Sprintf("f_%02d.go", f)), []byte(body.String()), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		openAPI, err := os.ReadFile(filepath.Join("..", "..", "testdata", "targets", "go-echo", "vulnerable", "openapi.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		projID := uploadProject(t, application.echo, token, "https://orders.example.test", []string{"orders.example.test"}, zipDirectory(t, bigDir), openAPI)

		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/projects/"+projID.String()+"/investigate", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		application.echo.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("POST /investigate = %d %s", rec.Code, rec.Body.String())
		}

		finalProj := waitForProjectState(t, application.echo, token, projID, 15*time.Second)
		if finalProj.State != project.StateFailed || finalProj.Failure == nil || finalProj.Failure.Code != investigation.CodeStaticAnalysisTimeout {
			t.Fatalf("project = state:%s failure:%+v, want failed/static_analysis_timeout", finalProj.State, finalProj.Failure)
		}
		if _, err := application.staticRepo.Results(t.Context(), projID); !errors.Is(err, static.ErrNotFound) {
			t.Errorf("expected no saved static results on timeout, got err=%v", err)
		}
	})

	t.Run("fatal_exit_saves_nothing", func(t *testing.T) {
		// Fake semgrep script that passes --version and fails scan with exit 2.
		fakeBin := filepath.Join(t.TempDir(), "fake-semgrep")
		script := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 1.99.0; exit 0; fi\necho '{\"results\":[],\"errors\":[]}'\nexit 2\n"
		if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil { // #nosec G306 -- Test fake binary requires execute bit.
			t.Fatal(err)
		}
		application, token := bootInvestigationApp(t, map[string]string{
			"WK_SEMGREP_PATH": fakeBin,
		}, bootOptions{checks: []checks.Check{}})

		targetDir := filepath.Join("..", "..", "testdata", "targets", "go-echo", "vulnerable")
		openAPI, err := os.ReadFile(filepath.Join(targetDir, "openapi.yaml")) // #nosec G304 -- Static test fixture path.
		if err != nil {
			t.Fatal(err)
		}
		projID := uploadProject(t, application.echo, token, "https://orders.example.test", []string{"orders.example.test"}, zipDirectory(t, targetDir), openAPI)

		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/projects/"+projID.String()+"/investigate", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		application.echo.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("POST /investigate = %d %s", rec.Code, rec.Body.String())
		}

		finalProj := waitForProjectState(t, application.echo, token, projID, 15*time.Second)
		if finalProj.State != project.StateFailed || finalProj.Failure == nil || finalProj.Failure.Code != investigation.CodeStaticAnalysisFailed {
			t.Fatalf("project = state:%s failure:%+v, want failed/static_analysis_failed", finalProj.State, finalProj.Failure)
		}
		for _, tbl := range []string{"investigation_models", "static_routes", "investigation_warnings"} {
			var n int
			if err := application.pool.QueryRow(t.Context(), "SELECT count(*) FROM "+tbl+" WHERE project_id = $1", projID).Scan(&n); err != nil || n != 0 {
				t.Errorf("table %s count after fatal exit = %d (err=%v), want 0", tbl, n, err)
			}
		}
	})
}
