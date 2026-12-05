package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/intake/intaketest"
	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/llm/llmtest"
	"github.com/sudabon/whiteknight/internal/project"
)

// serveSubprocessEnv makes the test binary run `server serve` instead of the tests.
const serveSubprocessEnv = "WK_TEST_SERVE_SUBPROCESS"

const llmTestAPIKey = "sk-startup-SECRET-0123456789abcdef"

type serveProcess struct {
	cmd    *exec.Cmd
	stdout bytes.Buffer
	stderr bytes.Buffer
	done   chan struct{}
	err    error
}

// startServeProcess runs the serve command in a child process with exactly the
// given WK_* variables (inherited WK_* variables are dropped).
func startServeProcess(t *testing.T, env map[string]string) *serveProcess {
	t.Helper()
	p := &serveProcess{done: make(chan struct{})}
	p.cmd = exec.CommandContext(context.Background(), os.Args[0], "-test.run=^$") //nolint:gosec // re-executes this test binary
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "WK_") {
			p.cmd.Env = append(p.cmd.Env, kv)
		}
	}
	p.cmd.Env = append(p.cmd.Env, serveSubprocessEnv+"=1")
	for k, v := range env {
		p.cmd.Env = append(p.cmd.Env, k+"="+v)
	}
	p.cmd.Stdout = &p.stdout
	p.cmd.Stderr = &p.stderr
	if err := p.cmd.Start(); err != nil {
		t.Fatalf("start serve subprocess: %v", err)
	}
	go func() {
		p.err = p.cmd.Wait()
		close(p.done)
	}()
	t.Cleanup(func() {
		select {
		case <-p.done:
		default:
			_ = p.cmd.Process.Kill()
			<-p.done
		}
	})
	return p
}

// exitCode waits for the process to exit on its own.
func (p *serveProcess) exitCode(t *testing.T) int {
	t.Helper()
	select {
	case <-p.done:
	case <-time.After(60 * time.Second):
		t.Fatal("serve subprocess did not exit")
	}
	var exitErr *exec.ExitError
	if errors.As(p.err, &exitErr) {
		return exitErr.ExitCode()
	}
	if p.err != nil {
		t.Fatalf("wait serve subprocess: %v", p.err)
	}
	return 0
}

// stop interrupts the process and waits for a graceful exit.
func (p *serveProcess) stop(t *testing.T) {
	t.Helper()
	if err := p.cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatalf("interrupt serve subprocess: %v", err)
	}
	if code := p.exitCode(t); code != 0 {
		t.Fatalf("serve subprocess exit code = %d after interrupt; stderr=%s", code, p.stderr.String())
	}
}

// waitHealthy polls /healthz until it answers 200.
func (p *serveProcess) waitHealthy(t *testing.T, addr string) {
	t.Helper()
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-p.done:
			t.Fatalf("serve subprocess exited early: %v; stderr=%s", p.err, p.stderr.String())
		default:
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/healthz", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("GET /healthz did not return 200 in time")
}

func baseServeEnv(t *testing.T, addr string) map[string]string {
	t.Helper()
	_, dbURL := testSuite.NewDB(t)
	ops, _ := writeOperatorsFile(t, "alice", "alice-llm-startup-token-0123456789abcdefghijklmnop")
	return map[string]string{
		"WK_HTTP_ADDR":          addr,
		"WK_DATABASE_URL":       dbURL,
		"WK_OPERATORS_FILE":     ops,
		"WK_KEKS":               "k1:" + makeTestKEKB64(21),
		"WK_ACTIVE_KEK_ID":      "k1",
		"WK_BLOB_DIR":           t.TempDir(),
		"WK_INTAKE_SOURCES_DIR": t.TempDir(),
	}
}

func writeTempFile(t *testing.T, name, content string) string {
	t.Helper()
	p := t.TempDir() + "/" + name
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestStartup_LLMConfig(t *testing.T) {
	failures := []struct {
		name     string
		env      map[string]string
		wantText []string
	}{
		{
			name: "ftp base url",
			env: map[string]string{
				"WK_LLM_ENABLED": "true", "WK_LLM_BASE_URL": "ftp://llm.internal/v1",
				"WK_LLM_MODEL": "local-model", "WK_LLM_API_KEY": llmTestAPIKey,
			},
			wantText: []string{"WK_LLM_BASE_URL"},
		},
		{
			name: "base url with user info",
			env: map[string]string{
				"WK_LLM_ENABLED": "true", "WK_LLM_BASE_URL": "https://user:" + llmTestAPIKey + "@llm.example.com/v1",
				"WK_LLM_MODEL": "local-model", "WK_LLM_API_KEY": llmTestAPIKey,
			},
			wantText: []string{"WK_LLM_BASE_URL"},
		},
		{
			name: "missing model",
			env: map[string]string{
				"WK_LLM_ENABLED": "true", "WK_LLM_BASE_URL": "http://llm.internal:8000/v1", "WK_LLM_API_KEY": llmTestAPIKey,
			},
			wantText: []string{"WK_LLM_MODEL"},
		},
		{
			name: "duplicate pricing name",
			env: map[string]string{
				"WK_LLM_API_KEY": llmTestAPIKey,
				"WK_LLM_PRICING_FILE": writeTempFile(t, "dup.yaml", "pricing:\n"+
					"  - {name: commercial-a, currency: USD, input_per_1m: \"3.00\", output_per_1m: \"15.00\"}\n"+
					"  - {name: commercial-a, currency: USD, input_per_1m: \"1.00\", output_per_1m: \"2.00\"}\n"),
			},
			wantText: []string{"WK_LLM_PRICING_FILE", "pricing[1].name"},
		},
		{
			name: "negative price",
			env: map[string]string{
				"WK_LLM_API_KEY": llmTestAPIKey,
				"WK_LLM_PRICING_FILE": writeTempFile(t, "neg.yaml", "pricing:\n"+
					"  - {name: commercial-a, currency: USD, input_per_1m: -1, output_per_1m: \"15.00\"}\n"),
			},
			wantText: []string{"WK_LLM_PRICING_FILE", "pricing[0].input_per_1m"},
		},
	}
	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) {
			env := baseServeEnv(t, pickUnusedLocalAddr(t))
			for k, v := range tc.env {
				env[k] = v
			}
			p := startServeProcess(t, env)
			if code := p.exitCode(t); code == 0 {
				t.Fatalf("exit code = 0, want non-zero; stdout=%s", p.stdout.String())
			}
			stderr := p.stderr.String()
			t.Logf("stderr: %s", stderr)
			for _, want := range tc.wantText {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr does not mention %q: %s", want, stderr)
				}
			}
			if strings.Contains(stderr+p.stdout.String(), llmTestAPIKey) {
				t.Errorf("output leaked the API key: stderr=%s", stderr)
			}
		})
	}

	t.Run("no llm settings starts and serves healthz", func(t *testing.T) {
		addr := pickUnusedLocalAddr(t)
		p := startServeProcess(t, baseServeEnv(t, addr))
		p.waitHealthy(t, addr)
		p.stop(t)
		if strings.Contains(p.stdout.String(), "plaintext") {
			t.Errorf("unexpected plaintext warning: %s", p.stdout.String())
		}
	})

	t.Run("http base url with api key warns", func(t *testing.T) {
		addr := pickUnusedLocalAddr(t)
		env := baseServeEnv(t, addr)
		env["WK_LLM_ENABLED"] = "true"
		env["WK_LLM_BASE_URL"] = "http://llm.internal:8000/v1"
		env["WK_LLM_MODEL"] = "local-model"
		env["WK_LLM_API_KEY"] = llmTestAPIKey
		p := startServeProcess(t, env)
		p.waitHealthy(t, addr)
		p.stop(t)
		logs := p.stdout.String()
		if !strings.Contains(logs, `"level":"WARN"`) || !strings.Contains(logs, "plaintext") {
			t.Errorf("no plaintext warning in logs: %s", logs)
		}
		if strings.Contains(logs+p.stderr.String(), llmTestAPIKey) {
			t.Errorf("logs leaked the API key: %s", logs)
		}
	})
}

// bootTestApp boots the engine in-process with env and stops it at cleanup.
func bootTestApp(t *testing.T, env map[string]string) *app {
	t.Helper()
	application, err := bootApp(t.Context(), lookupFromMap(env), io.Discard, bootOptions{})
	if err != nil {
		t.Fatalf("bootApp: %v", err)
	}
	t.Cleanup(func() {
		_ = application.listener.Close()
		application.shutdownResources()
	})
	return application
}

func apiRequest(t *testing.T, a *app, req *http.Request, token string) (int, []byte) {
	t.Helper()
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	a.echo.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

type llmUsageView struct {
	LLMEnabled bool   `json:"llm_enabled"`
	Model      string `json:"model"`
	Totals     struct {
		Calls        int64 `json:"calls"`
		InputTokens  int64 `json:"input_tokens"`
		OutputTokens int64 `json:"output_tokens"`
	} `json:"totals"`
	ByStage []struct {
		Stage        string `json:"stage"`
		Calls        int64  `json:"calls"`
		InputTokens  int64  `json:"input_tokens"`
		OutputTokens int64  `json:"output_tokens"`
	} `json:"by_stage"`
	CostForecasts []struct {
		Pricing  string      `json:"pricing"`
		Currency string      `json:"currency"`
		Total    json.Number `json:"total"`
		Stages   struct {
			Investigating json.Number `json:"investigating"`
			Verifying     json.Number `json:"verifying"`
			Reporting     json.Number `json:"reporting"`
		} `json:"by_stage"`
	} `json:"cost_forecasts"`
}

func getLLMUsage(t *testing.T, a *app, projectID uuid.UUID, token string) llmUsageView {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/projects/"+projectID.String()+"/llm-usage", nil)
	code, body := apiRequest(t, a, req, token)
	if code != http.StatusOK {
		t.Fatalf("GET llm-usage = %d %s", code, body)
	}
	var v llmUsageView
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	return v
}

func TestWiring_LLM(t *testing.T) {
	token := "llm-wiring-test-token-0123456789abcdefghijkl"
	env := baseServeEnv(t, "127.0.0.1:0")
	ops, _ := writeOperatorsFile(t, "op-1", token)
	env["WK_OPERATORS_FILE"] = ops
	a := bootTestApp(t, env)

	if a.llmGateway == nil {
		t.Fatal("LLM gateway not wired")
	}
	var proj *project.Project
	if err := db.WithTx(t.Context(), a.pool, func(txCtx context.Context, tx pgx.Tx) error {
		var txErr error
		proj, txErr = a.projects.CreateTx(txCtx, tx, project.Metadata{
			Name: "llm-wiring", StartURL: "https://shop.example.com/", AllowedAPIDomains: []string{"api.example.com"},
			AllowedInternalCIDRs: []string{}, RateLimitRPS: 5, MaxConcurrency: 2, RequestTimeoutSeconds: 30,
		}, "op-1", nil)
		return txErr
	}); err != nil {
		t.Fatal(err)
	}

	usage := getLLMUsage(t, a, proj.ID, token)
	if usage.LLMEnabled || usage.Model != "" || usage.Totals.Calls != 0 || len(usage.ByStage) != 3 || len(usage.CostForecasts) != 0 {
		t.Errorf("usage = %+v", usage)
	}
	_, err := a.llmGateway.Complete(t.Context(), llm.Request{
		ProjectID: proj.ID, Stage: llm.StageInvestigating, Purpose: "normalize.auth_inference",
		Messages: []llm.Message{{Role: llm.RoleUser, Content: "hello"}},
	})
	if !errors.Is(err, llm.ErrUnavailable) {
		t.Errorf("Complete with LLM disabled = %v, want unavailable", err)
	}
}

// createProjectViaAPI creates a project through POST /api/v1/projects.
func createProjectViaAPI(t *testing.T, a *app, token string) uuid.UUID {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if err := w.WriteField("metadata", `{"name":"llm-integration","start_url":"https://api.example.test/","allowed_api_domains":["api.example.test"]}`); err != nil {
		t.Fatal(err)
	}
	for _, part := range []struct{ field, file, data string }{
		{"source_zip", "source.zip", string(intaketest.Zip(t, map[string]string{"repo-main/main.go": "package main\n"}))},
		{"openapi_yaml", "openapi.yaml", "openapi: 3.0.3\ninfo: {title: llm-integration, version: '1'}\npaths: {}\n"},
	} {
		fw, err := w.CreateFormFile(part.field, part.file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(fw, part.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/projects", &buf)
	req.Header.Set("Content-Type", w.FormDataContentType())
	code, body := apiRequest(t, a, req, token)
	if code != http.StatusCreated {
		t.Fatalf("POST /projects = %d %s", code, body)
	}
	var created struct {
		ID uuid.UUID `json:"id"`
	}
	if err := json.Unmarshal(body, &created); err != nil || created.ID == uuid.Nil {
		t.Fatalf("decode created project %s: %v", body, err)
	}
	return created.ID
}

func TestLLMMeteringIntegration(t *testing.T) {
	token := "llm-integration-test-token-0123456789abcdefghijkl"
	fakeA := llmtest.NewServer()
	defer fakeA.Close()
	fakeB := llmtest.NewServer()
	defer fakeB.Close()

	env := baseServeEnv(t, "127.0.0.1:0")
	ops, _ := writeOperatorsFile(t, "op-1", token)
	env["WK_OPERATORS_FILE"] = ops
	env["WK_LLM_ENABLED"] = "true"
	env["WK_LLM_BASE_URL"] = fakeA.BaseURL()
	env["WK_LLM_MODEL"] = "local-model"
	env["WK_LLM_PRICING_FILE"] = writeTempFile(t, "pricing.yaml",
		"pricing:\n  - {name: commercial-a, currency: USD, input_per_1m: \"3.00\", output_per_1m: \"15.00\"}\n")

	appA := bootTestApp(t, env)
	projectID := createProjectViaAPI(t, appA, token)

	calls := []struct {
		stage   llm.Stage
		purpose string
		in, out int64
	}{
		{llm.StageInvestigating, "normalize.auth_inference", 100, 20},
		{llm.StageVerifying, "oracle.inconclusive_note", 200, 40},
		{llm.StageReporting, "report.fix_guidance", 50, 10},
	}
	for _, c := range calls {
		fakeA.SetScenario(llmtest.Scenario{Content: "ok", Usage: &llmtest.Usage{PromptTokens: c.in, CompletionTokens: c.out}})
		resp, err := appA.llmGateway.Complete(t.Context(), llm.Request{
			ProjectID: projectID, Stage: c.stage, Purpose: c.purpose,
			Messages: []llm.Message{{Role: llm.RoleUser, Content: "hello"}},
		})
		if err != nil || resp.Content != "ok" {
			t.Fatalf("%s call = %+v, %v", c.stage, resp, err)
		}
	}

	usage := getLLMUsage(t, appA, projectID, token)
	if !usage.LLMEnabled || usage.Model != "local-model" || usage.Totals.Calls != 3 || usage.Totals.InputTokens != 350 || usage.Totals.OutputTokens != 70 {
		t.Errorf("usage totals = %+v", usage)
	}
	for i, c := range calls {
		if s := usage.ByStage[i]; s.Stage != string(c.stage) || s.Calls != 1 || s.InputTokens != c.in || s.OutputTokens != c.out {
			t.Errorf("by_stage[%d] = %+v, want %s %d/%d", i, s, c.stage, c.in, c.out)
		}
	}
	if len(usage.CostForecasts) != 1 {
		t.Fatalf("forecasts = %+v", usage.CostForecasts)
	}
	f := usage.CostForecasts[0]
	if f.Pricing != "commercial-a" || f.Currency != "USD" || f.Total != "0.002100" ||
		f.Stages.Investigating != "0.000600" || f.Stages.Verifying != "0.001200" || f.Stages.Reporting != "0.000300" {
		t.Errorf("forecast = %+v", f)
	}

	// Restart with only the settings changed: another endpoint and model.
	_ = appA.listener.Close()
	appA.shutdownResources()
	env["WK_LLM_BASE_URL"] = fakeB.BaseURL()
	env["WK_LLM_MODEL"] = "commercial-model"
	env["WK_LLM_API_KEY"] = llmTestAPIKey
	appB := bootTestApp(t, env)

	fakeB.SetScenario(llmtest.Scenario{Content: "switched", Usage: &llmtest.Usage{PromptTokens: 7, CompletionTokens: 3}})
	if resp, err := appB.llmGateway.Complete(t.Context(), llm.Request{
		ProjectID: projectID, Stage: llm.StageReporting, Purpose: "report.fix_guidance",
		Messages: []llm.Message{{Role: llm.RoleUser, Content: "hello"}},
	}); err != nil || resp.Content != "switched" {
		t.Fatalf("call after restart = %+v, %v", resp, err)
	}
	if n := fakeA.RequestCount(); n != 3 {
		t.Errorf("old endpoint received %d requests, want 3 (none after restart)", n)
	}
	reqs := fakeB.Requests()
	if len(reqs) != 1 || !strings.Contains(string(reqs[0].Body), `"model":"commercial-model"`) ||
		reqs[0].Header.Get("Authorization") != "Bearer "+llmTestAPIKey {
		t.Fatalf("new endpoint requests = %+v", reqs)
	}
	var model string
	if err := appB.pool.QueryRow(t.Context(), `SELECT model FROM llm_usage_records ORDER BY id DESC LIMIT 1`).Scan(&model); err != nil || model != "commercial-model" {
		t.Errorf("last recorded model = %q, %v; want commercial-model", model, err)
	}
	if usage := getLLMUsage(t, appB, projectID, token); usage.Model != "commercial-model" || usage.Totals.Calls != 4 {
		t.Errorf("usage after restart = %+v", usage)
	}
}
