package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/sudabon/whiteknight/internal/blob"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/db/dbtest"
	"github.com/sudabon/whiteknight/internal/jobs"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/project"
)

var testSuite *dbtest.Suite

func TestMain(m *testing.M) {
	// Subprocess mode: run the real serve command (see startServeProcess).
	if os.Getenv(serveSubprocessEnv) == "1" {
		os.Exit(runCLI(context.Background(), []string{"serve"}, os.LookupEnv, os.Stdout, os.Stderr))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	suite, err := dbtest.NewSuite(ctx)
	cancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to start dbtest suite: %v\n", err)
		os.Exit(1)
	}
	testSuite = suite

	code := m.Run()

	closeCtx, closeCancel := context.WithTimeout(context.Background(), 30*time.Second)
	_ = suite.Close(closeCtx)
	closeCancel()

	os.Exit(code)
}

func makeTestKEKB64(seed byte) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func writeOperatorsFile(t *testing.T, id, token string) (path string, hashHex string) {
	t.Helper()
	sum := sha256.Sum256([]byte(token))
	hashHex = hex.EncodeToString(sum[:])
	p := filepath.Join(t.TempDir(), "operators.yaml")
	content := fmt.Sprintf("operators:\n  - id: %s\n    token_sha256: %q\n", id, hashHex)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write operators file: %v", err)
	}
	return p, hashHex
}

func lookupFromMap(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func pickUnusedLocalAddr(t *testing.T) string {
	t.Helper()
	lc := net.ListenConfig{}
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick unused port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

type startupCheck struct{ checks.Check }

func (startupCheck) Class() model.VulnClass { return model.ClassBOLA }
func (startupCheck) Destructive() bool      { return false }

func TestStartupRegistry(t *testing.T) {
	lookup := func(string) (string, bool) {
		t.Fatal("registry validation must finish before startup loads config")
		return "", false
	}
	application, err := bootApp(t.Context(), lookup, io.Discard, bootOptions{
		checks: []checks.Check{startupCheck{}, startupCheck{}},
	})
	if application != nil || err == nil || !strings.Contains(err.Error(), "bola") {
		t.Errorf("bootApp = %v, %v, want a duplicate class error mentioning bola", application, err)
	}
}

func TestStartupInvalidSQLiConfig(t *testing.T) {
	env := map[string]string{
		"WK_SQLI_TIME_DELAY_SECONDS": "11",
	}
	application, err := bootApp(t.Context(), lookupFromMap(env), io.Discard, bootOptions{})
	if application != nil {
		t.Fatalf("bootApp succeeded unexpectedly with invalid SQLi delay")
	}
	if err == nil {
		t.Fatal("bootApp returned nil error for WK_SQLI_TIME_DELAY_SECONDS=11")
	}
	msg := err.Error()
	if !strings.Contains(msg, "sqli_time_delay_seconds") || !strings.Contains(msg, "1") || !strings.Contains(msg, "10") {
		t.Errorf("bootApp error = %q, want setting name sqli_time_delay_seconds and allowed range 1..10", msg)
	}
}

func TestServe_FailClosedAndHealthyStartup(t *testing.T) {
	_, dbURL := testSuite.NewDB(t)
	kekB64 := makeTestKEKB64(42)
	validToken := "alice-serve-test-token-0123456789abcdefghijklmnopqrstuvwxyz"
	opsPath, aliceHash := writeOperatorsFile(t, "alice", validToken)
	sysOpsPath, sysHash := writeOperatorsFile(t, "system", validToken)

	t.Run("missing_operators_file_exits_1_no_port", func(t *testing.T) {
		addr := pickUnusedLocalAddr(t)
		env := map[string]string{
			"WK_HTTP_ADDR":          addr,
			"WK_DATABASE_URL":       dbURL,
			"WK_KEKS":               "k1:" + kekB64,
			"WK_ACTIVE_KEK_ID":      "k1",
			"WK_BLOB_DIR":           t.TempDir(),
			"WK_INTAKE_SOURCES_DIR": t.TempDir(),
		}
		var stdout, stderr bytes.Buffer
		code := runCLI(context.Background(), []string{"serve"}, lookupFromMap(env), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if strings.Contains(stderr.String(), kekB64) {
			t.Errorf("stderr leaked KEK: %s", stderr.String())
		}
		d := net.Dialer{Timeout: 200 * time.Millisecond}
		if conn, err := d.DialContext(context.Background(), "tcp", addr); err == nil {
			_ = conn.Close()
			t.Fatalf("port %s was opened despite startup failure", addr)
		}
	})

	t.Run("missing_kek_exits_1_no_secrets_in_stderr", func(t *testing.T) {
		addr := pickUnusedLocalAddr(t)
		env := map[string]string{
			"WK_HTTP_ADDR":          addr,
			"WK_DATABASE_URL":       dbURL,
			"WK_OPERATORS_FILE":     opsPath,
			"WK_ACTIVE_KEK_ID":      "k1",
			"WK_BLOB_DIR":           t.TempDir(),
			"WK_INTAKE_SOURCES_DIR": t.TempDir(),
		}
		var stdout, stderr bytes.Buffer
		code := runCLI(context.Background(), []string{"serve"}, lookupFromMap(env), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if strings.Contains(stderr.String(), aliceHash) {
			t.Errorf("stderr leaked hash: %s", stderr.String())
		}
	})

	t.Run("reserved_system_operator_exits_1_no_hash_leaked", func(t *testing.T) {
		addr := pickUnusedLocalAddr(t)
		env := map[string]string{
			"WK_HTTP_ADDR":          addr,
			"WK_DATABASE_URL":       dbURL,
			"WK_OPERATORS_FILE":     sysOpsPath,
			"WK_KEKS":               "k1:" + kekB64,
			"WK_ACTIVE_KEK_ID":      "k1",
			"WK_BLOB_DIR":           t.TempDir(),
			"WK_INTAKE_SOURCES_DIR": t.TempDir(),
		}
		var stdout, stderr bytes.Buffer
		code := runCLI(context.Background(), []string{"serve"}, lookupFromMap(env), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1", code)
		}
		if !strings.Contains(stderr.String(), "system") {
			t.Errorf("stderr should mention reserved id system: %s", stderr.String())
		}
		for _, secret := range []string{sysHash, kekB64} {
			if strings.Contains(stderr.String(), secret) {
				t.Errorf("stderr leaked secret %q: %s", secret, stderr.String())
			}
		}
	})

	t.Run("healthy_startup_serves_healthz_200_and_graceful_shutdown", func(t *testing.T) {
		env := map[string]string{
			"WK_HTTP_ADDR":          "127.0.0.1:0",
			"WK_DATABASE_URL":       dbURL,
			"WK_OPERATORS_FILE":     opsPath,
			"WK_KEKS":               "k1:" + kekB64,
			"WK_ACTIVE_KEK_ID":      "k1",
			"WK_BLOB_DIR":           t.TempDir(),
			"WK_INTAKE_SOURCES_DIR": t.TempDir(),
		}
		ctx, cancel := context.WithCancel(context.Background())
		var logBuf bytes.Buffer
		application, err := bootApp(ctx, lookupFromMap(env), &logBuf, bootOptions{})
		if err != nil {
			cancel()
			t.Fatalf("bootApp: %v", err)
		}
		if application.registry == nil {
			t.Error("bootApp did not initialize the Check registry")
		}

		serveDone := make(chan error, 1)
		go func() {
			serveDone <- application.Serve(ctx)
		}()

		client := &http.Client{Timeout: 2 * time.Second}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+application.Addr()+"/healthz", nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			t.Fatalf("GET /healthz: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /healthz status = %d, want 200", resp.StatusCode)
		}
		var body map[string]string
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode /healthz: %v", err)
		}
		if body["status"] != "ok" {
			t.Errorf("/healthz body = %+v, want status=ok", body)
		}

		cancel()
		select {
		case err := <-serveDone:
			if err != nil {
				t.Fatalf("graceful Serve error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for graceful shutdown")
		}
	})
}

func TestRestart_InterruptsRunningJob(t *testing.T) {
	ctx := context.Background()
	_, dbURL := testSuite.NewDB(t)
	kekB64 := makeTestKEKB64(99)
	aliceToken := "alice-restart-test-token-0123456789abcdefghijklmnopqrstuvwxyz"
	opsPath, _ := writeOperatorsFile(t, "alice", aliceToken)
	blobDir := t.TempDir()
	sourcesDir := t.TempDir()

	baseEnv := func() map[string]string {
		return map[string]string{
			"WK_HTTP_ADDR":          "127.0.0.1:0",
			"WK_DATABASE_URL":       dbURL,
			"WK_OPERATORS_FILE":     opsPath,
			"WK_KEKS":               "k1:" + kekB64,
			"WK_ACTIVE_KEK_ID":      "k1",
			"WK_BLOB_DIR":           blobDir,
			"WK_INTAKE_SOURCES_DIR": sourcesDir,
		}
	}

	// Boot App A with a test job handler that blocks forever until released.
	appACtx, appACancel := context.WithCancel(ctx)
	jobStarted := make(chan struct{})
	releaseBlockedJob := make(chan struct{})
	t.Cleanup(func() {
		close(releaseBlockedJob)
		appACancel()
	})

	appA, err := bootApp(appACtx, lookupFromMap(baseEnv()), &bytes.Buffer{}, bootOptions{
		registerJobs: func(r *jobs.Runner) {
			r.Register("blocking_investigation", func(_ context.Context, _ jobs.Job) error {
				close(jobStarted)
				<-releaseBlockedJob
				return nil
			})
		},
	})
	if err != nil {
		t.Fatalf("boot App A: %v", err)
	}

	// Create project, transition to investigating, and enqueue blocking job on App A.
	var proj *project.Project
	if err = db.WithTx(ctx, appA.pool, func(txCtx context.Context, tx pgx.Tx) error {
		var txErr error
		proj, txErr = appA.projects.CreateTx(txCtx, tx, project.Metadata{
			Name:                  "restart-target",
			StartURL:              "https://shop.example.com/",
			AllowedAPIDomains:     []string{"api.shop.example.com"},
			AllowedInternalCIDRs:  []string{},
			RateLimitRPS:          5,
			MaxConcurrency:        2,
			RequestTimeoutSeconds: 30,
		}, "alice", nil)
		if txErr != nil {
			return txErr
		}
		if _, txErr = appA.projects.TransitionTx(txCtx, tx, project.TransitionRequest{
			ProjectID: proj.ID,
			From:      []project.State{project.StateCreated},
			To:        project.StateInvestigating,
			Actor:     "alice",
		}); txErr != nil {
			return txErr
		}
		_, txErr = appA.runner.Enqueue(txCtx, tx, proj.ID, "blocking_investigation", nil)
		return txErr
	}); err != nil {
		t.Fatalf("seed project + job on App A: %v", err)
	}

	select {
	case <-jobStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("blocking job did not start on App A")
	}

	// Discard App A without graceful shutdown (simulating abrupt process crash):
	// close listener and cancel App A context so the running job stays "running" in DB.
	_ = appA.listener.Close()
	appACancel()
	appA.pool.Close()
	_ = appA.blobs.Close()

	// Boot App B against the exact same database.
	appBCtx, appBCancel := context.WithCancel(ctx)
	defer appBCancel()

	appB, err := bootApp(appBCtx, lookupFromMap(baseEnv()), &bytes.Buffer{}, bootOptions{})
	if err != nil {
		t.Fatalf("boot App B: %v", err)
	}
	defer func() {
		_ = appB.listener.Close()
		appB.shutdownResources()
	}()

	// Query GET /api/v1/projects/{id} via App B's HTTP handler.
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/projects/"+proj.ID.String(), nil)
	req.Header.Set("Authorization", "Bearer "+aliceToken)
	rec := httptest.NewRecorder()
	appB.echo.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /projects/{id} on App B status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	var body struct {
		State   string `json:"state"`
		Failure *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"failure"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if body.State != "failed" || body.Failure == nil || body.Failure.Code != "interrupted" {
		t.Fatalf("App B GET /projects/{id} = %+v, want state=failed failure.code=interrupted", body)
	}
}

func TestStartupRunsIntakeReconcile(t *testing.T) {
	_, dbURL := testSuite.NewEmptyDB(t)
	ops, _ := writeOperatorsFile(t, "alice", "alice-test-token-0123456789abcdefghijklmnopqrstuvwxyz")
	sources, blobs := t.TempDir(), t.TempDir()
	id := uuid.NewString()
	leftover := filepath.Join(sources, ".staging", "interrupted")
	orphan := filepath.Join(sources, id)
	for _, dir := range []string{leftover, orphan} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "data"), []byte("leftover"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	store, err := blob.NewLocalFS(blobs)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	key := "projects/" + id + "/intake/source.zip"
	if _, putErr := store.Put(t.Context(), key, strings.NewReader("leftover")); putErr != nil {
		t.Fatal(putErr)
	}
	env := map[string]string{
		"WK_HTTP_ADDR": "127.0.0.1:0", "WK_DATABASE_URL": dbURL, "WK_OPERATORS_FILE": ops,
		"WK_KEKS": "k1:" + makeTestKEKB64(7), "WK_ACTIVE_KEK_ID": "k1", "WK_BLOB_DIR": blobs,
		"WK_INTAKE_SOURCES_DIR": sources,
	}
	application, err := bootApp(t.Context(), lookupFromMap(env), io.Discard, bootOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = application.listener.Close()
		application.shutdownResources()
	})
	for _, dir := range []string{leftover, orphan} {
		if _, statErr := os.Lstat(dir); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("%s remains after boot: %v", dir, statErr)
		}
	}
	if _, statErr := store.Stat(t.Context(), key); !errors.Is(statErr, blob.ErrNotFound) {
		t.Errorf("orphan original remains after boot: %v", statErr)
	}
	if application.httpSrv.ReadTimeout < application.cfg.Intake.Timeout || application.httpSrv.WriteTimeout < application.cfg.Intake.Timeout {
		t.Fatal("server deadlines are shorter than intake preparation")
	}
}

// TestServe_AuditWiring checks that boot wires the audit trail: transitions are
// recorded through the hook and exposed by GET /projects/{id}/audit, and the
// Scope Gate is constructed with the same recorder.
func TestServe_AuditWiring(t *testing.T) {
	_, dbURL := testSuite.NewDB(t)
	token := "audit-wiring-test-token-0123456789abcdefghijkl"
	ops, _ := writeOperatorsFile(t, "op-1", token)
	env := map[string]string{
		"WK_HTTP_ADDR": "127.0.0.1:0", "WK_DATABASE_URL": dbURL, "WK_OPERATORS_FILE": ops,
		"WK_KEKS": "k1:" + makeTestKEKB64(9), "WK_ACTIVE_KEK_ID": "k1", "WK_BLOB_DIR": t.TempDir(),
		"WK_INTAKE_SOURCES_DIR": t.TempDir(),
	}
	application, err := bootApp(t.Context(), lookupFromMap(env), io.Discard, bootOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = application.listener.Close()
		application.shutdownResources()
	})
	if application.gate == nil || application.recorder == nil {
		t.Fatal("scope gate or audit recorder not wired")
	}

	ctx := t.Context()
	var proj *project.Project
	if err := db.WithTx(ctx, application.pool, func(txCtx context.Context, tx pgx.Tx) error {
		var txErr error
		proj, txErr = application.projects.CreateTx(txCtx, tx, project.Metadata{
			Name: "wiring", StartURL: "https://shop.example.com/", AllowedAPIDomains: []string{"api.example.com"},
			AllowedInternalCIDRs: []string{}, RateLimitRPS: 5, MaxConcurrency: 2, RequestTimeoutSeconds: 30,
		}, "op-1", nil)
		return txErr
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := application.projects.Cancel(ctx, proj.ID, "op-1"); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/projects/"+proj.ID.String()+"/audit?type=state_transition", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	application.echo.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET audit = %d %s", rec.Code, rec.Body.String())
	}
	var page struct {
		Events []struct {
			Actor  map[string]string `json:"actor"`
			Detail map[string]any    `json:"detail"`
		} `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Events) != 2 {
		t.Fatalf("state_transition events = %d, want 2 (created, cancelled)", len(page.Events))
	}
	last := page.Events[1]
	if last.Actor["kind"] != "operator" || last.Actor["id"] != "op-1" || last.Detail["to"] != "cancelled" {
		t.Fatalf("cancel event = %+v", last)
	}
}
