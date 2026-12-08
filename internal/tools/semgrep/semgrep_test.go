package semgrep_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/tools/semgrep"
)

// TestHelperProcess acts as a deterministic fake Semgrep binary for unit tests.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("WK_FAKE_SEMGREP") != "1" {
		return
	}
	mode := os.Getenv("WK_FAKE_MODE")
	args := os.Args
	// Strip everything up to "--"
	for i, a := range args {
		if a == "--" {
			args = args[i+1:]
			break
		}
	}

	// Marker file if requested (for TestAuditFailurePreventsLaunch).
	if marker := os.Getenv("WK_FAKE_MARKER"); marker != "" {
		_ = os.WriteFile(marker, []byte("launched"), 0o600) // #nosec G703 -- Test helper controlled path.
	}

	// Always handle --version unless overridden.
	if len(args) > 0 && args[0] == "--version" {
		if ver := os.Getenv("WK_FAKE_VERSION"); ver != "" {
			fmt.Println(ver)
			os.Exit(0)
		}
		if mode == "version_fail" {
			fmt.Fprintln(os.Stderr, "version failed")
			os.Exit(2)
		}
		fmt.Println("1.99.0")
		os.Exit(0)
	}

	switch mode {
	case "ok":
		fmt.Println(`{"version":"1.99.0","results":[],"errors":[]}`)
		os.Exit(0)
	case "fatal_exit":
		fmt.Fprintln(os.Stderr, "fatal internal error")
		fmt.Println(`{"results":[{"check_id":"partial","path":"a.go","start":{"line":1,"col":1,"offset":0},"end":{"line":1,"col":2,"offset":1},"extra":{"message":"partial","metadata":{},"severity":"ERROR"}}],"errors":[]}`)
		os.Exit(2)
	case "bad_json":
		fmt.Println(`not valid json{{{`)
		os.Exit(0)
	case "timeout_with_grandchild":
		// Ignore SIGTERM so the runner must escalate to SIGKILL after WaitDelay.
		signal.Ignore(syscall.SIGTERM)
		child := exec.CommandContext(t.Context(), "sleep", "60")
		if err := child.Start(); err == nil {
			if pidFile := os.Getenv("WK_FAKE_PIDFILE"); pidFile != "" {
				_ = os.WriteFile(pidFile, []byte(strconv.Itoa(child.Process.Pid)), 0o600) // #nosec G703 -- Test helper controlled path.
			}
		}
		time.Sleep(60 * time.Second)
		os.Exit(0)
	case "sleep_cancel":
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGTERM)
		select {
		case <-sigCh:
			os.Exit(143)
		case <-time.After(30 * time.Second):
			os.Exit(0)
		}
	case "huge_output":
		// Emit 2 MiB of stdout continuously and also write large stderr.
		chunk := strings.Repeat("a", 64*1024)
		for range 32 {
			_, _ = os.Stdout.WriteString(chunk)
		}
		os.Exit(0)
	default:
		fmt.Println(`{"version":"1.99.0","results":[],"errors":[]}`)
		os.Exit(0)
	}
}

func newFakeRunner(t *testing.T, mode string, auditor semgrep.Auditor, extraEnv ...string) *semgrep.Runner {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	env := append([]string{
		"WK_FAKE_SEMGREP=1",
		"WK_FAKE_MODE=" + mode,
	}, extraEnv...)
	return &semgrep.Runner{
		BinaryPath:      exe,
		MinVersion:      "1.99.0",
		Timeout:         10 * time.Second,
		FileTimeout:     30 * time.Second,
		MaxMemoryMB:     2048,
		MaxOutputBytes:  64 << 20,
		MaxTargetBytes:  1 << 20,
		Jobs:            2,
		WaitDelay:       300 * time.Millisecond,
		Auditor:         auditor,
		ExtraArgsPrefix: []string{"-test.run=TestHelperProcess", "--"},
		ExtraEnv:        env,
	}
}

func TestBuildArgs(t *testing.T) {
	got := semgrep.BuildArgs(semgrep.ScanArgsOptions{
		BuiltinRulesPath: "/tmp/run-1/rules/builtin.yaml",
		CheckRulesPath:   "/tmp/run-1/rules/checks.yaml",
		SourceDir:        "/tmp/run-1/src",
		FileTimeout:      30 * time.Second,
		MaxMemoryMB:      2048,
		MaxTargetBytes:   1 << 20,
		Jobs:             2,
	})
	want := []string{
		"scan",
		"--config", "/tmp/run-1/rules/builtin.yaml",
		"--config", "/tmp/run-1/rules/checks.yaml",
		"--json",
		"--dataflow-traces",
		"--metrics=off",
		"--disable-version-check",
		"--no-git-ignore",
		"--timeout", "30",
		"--max-memory", "2048",
		"--max-target-bytes", "1048576",
		"--jobs", "2",
		"/tmp/run-1/src",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("BuildArgs =\n  %q\nwant:\n  %q", got, want)
	}

	// Verify exactly two --config flags and both are local paths.
	configCount := 0
	for i, arg := range got {
		if arg == "--config" {
			configCount++
			if i+1 >= len(got) || !strings.HasPrefix(got[i+1], "/") {
				t.Errorf("non-local --config value: %v", got)
			}
		}
	}
	if configCount != 2 {
		t.Errorf("configCount = %d, want 2", configCount)
	}
}

func TestBuildEnv(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9999")
	t.Setenv("SEMGREP_APP_TOKEN", "super-secret-token")
	t.Setenv("WK_KEKS", "k1:secret")

	env := semgrep.BuildEnv("/tmp/wk-run-42")
	want := []string{
		"PATH=" + semgrep.DefaultChildPATH,
		"HOME=/tmp/wk-run-42",
		"XDG_CONFIG_HOME=/tmp/wk-run-42",
		"XDG_CACHE_HOME=/tmp/wk-run-42",
		"LANG=C.UTF-8",
		"SEMGREP_SEND_METRICS=off",
		"SEMGREP_ENABLE_VERSION_CHECK=0",
		"PYTHONNOUSERSITE=1",
	}
	if !slices.Equal(env, want) {
		t.Fatalf("BuildEnv =\n  %q\nwant:\n  %q", env, want)
	}
	for _, entry := range env {
		for _, forbidden := range []string{"HTTPS_PROXY", "HTTP_PROXY", "SEMGREP_APP_TOKEN", "WK_KEKS", "super-secret-token"} {
			if strings.Contains(entry, forbidden) {
				t.Errorf("BuildEnv leaked forbidden entry %q", entry)
			}
		}
	}
}

func TestRunTimeoutKillsProcessGroup(t *testing.T) {
	workDir := t.TempDir()
	pidFile := filepath.Join(workDir, "grandchild.pid")
	r := newFakeRunner(t, "timeout_with_grandchild", semgrep.NoopAuditor{}, "WK_FAKE_PIDFILE="+pidFile)
	r.Timeout = 400 * time.Millisecond
	r.WaitDelay = 300 * time.Millisecond

	_, err := r.Scan(t.Context(), semgrep.ScanRequest{
		ProjectID:        uuid.New(),
		WorkDir:          workDir,
		SourceDir:        workDir,
		BuiltinRulesPath: filepath.Join(workDir, "builtin.yaml"),
		CheckRulesPath:   filepath.Join(workDir, "checks.yaml"),
		RulesDigest:      "abc",
	})
	code, ok := semgrep.CodeOf(err)
	if !ok || code != semgrep.CodeAnalysisTimeout {
		t.Fatalf("Scan error = %v (code=%q), want %q", err, code, semgrep.CodeAnalysisTimeout)
	}

	rawPID, err := os.ReadFile(pidFile) // #nosec G304 -- Test-generated file inside t.TempDir().
	if err != nil {
		t.Fatalf("read grandchild pid file: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil {
		t.Fatalf("parse grandchild pid: %v", err)
	}

	// Give the OS a moment to reap the killed grandchild.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("grandchild process %d still alive after timeout", pid)
}

func TestRunCancelStopsWithin5s(t *testing.T) {
	workDir := t.TempDir()
	r := newFakeRunner(t, "sleep_cancel", semgrep.NoopAuditor{})
	r.Timeout = 30 * time.Second

	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	_, err := r.Scan(ctx, semgrep.ScanRequest{
		ProjectID:        uuid.New(),
		WorkDir:          workDir,
		SourceDir:        workDir,
		BuiltinRulesPath: filepath.Join(workDir, "builtin.yaml"),
		CheckRulesPath:   filepath.Join(workDir, "checks.yaml"),
		RulesDigest:      "abc",
	})
	elapsed := time.Since(start)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Scan error = %v, want context.Canceled", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("cancel took %s, want <= 5s", elapsed)
	}
}

func TestRunOutputLimit(t *testing.T) {
	workDir := t.TempDir()
	r := newFakeRunner(t, "huge_output", semgrep.NoopAuditor{})
	r.MaxOutputBytes = 1024 // 1 KiB limit vs 2 MiB output

	_, err := r.Scan(t.Context(), semgrep.ScanRequest{
		ProjectID:        uuid.New(),
		WorkDir:          workDir,
		SourceDir:        workDir,
		BuiltinRulesPath: filepath.Join(workDir, "builtin.yaml"),
		CheckRulesPath:   filepath.Join(workDir, "checks.yaml"),
		RulesDigest:      "abc",
	})
	code, ok := semgrep.CodeOf(err)
	if !ok || code != semgrep.CodeAnalysisFailed {
		t.Fatalf("Scan error = %v (code=%q), want %q", err, code, semgrep.CodeAnalysisFailed)
	}
}

func TestVersionCheck(t *testing.T) {
	t.Run("missing_binary", func(t *testing.T) {
		r := &semgrep.Runner{
			BinaryPath: "/nonexistent/path/to/semgrep-does-not-exist",
			MinVersion: "1.99.0",
			Auditor:    semgrep.NoopAuditor{},
		}
		_, err := r.CheckVersion(t.Context(), uuid.New(), t.TempDir())
		code, ok := semgrep.CodeOf(err)
		if !ok || code != semgrep.CodeAnalyzerUnavailable {
			t.Fatalf("CheckVersion error = %v (code=%q), want %q", err, code, semgrep.CodeAnalyzerUnavailable)
		}
	})

	t.Run("old_version", func(t *testing.T) {
		r := newFakeRunner(t, "ok", semgrep.NoopAuditor{}, "WK_FAKE_VERSION=1.50.0")
		r.MinVersion = "1.99.0"
		_, err := r.CheckVersion(t.Context(), uuid.New(), t.TempDir())
		code, ok := semgrep.CodeOf(err)
		if !ok || code != semgrep.CodeAnalyzerUnavailable {
			t.Fatalf("CheckVersion error = %v (code=%q), want %q", err, code, semgrep.CodeAnalyzerUnavailable)
		}
	})

	t.Run("compatible_version", func(t *testing.T) {
		r := newFakeRunner(t, "ok", semgrep.NoopAuditor{}, "WK_FAKE_VERSION=1.99.0")
		r.MinVersion = "1.99.0"
		ver, err := r.CheckVersion(t.Context(), uuid.New(), t.TempDir())
		if err != nil {
			t.Fatalf("CheckVersion unexpected error: %v", err)
		}
		if ver != "1.99.0" {
			t.Errorf("version = %q, want 1.99.0", ver)
		}
	})
}

func TestParseOutput(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "scan_output.golden.json"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	out, err := semgrep.ParseOutput(raw)
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	if len(out.Results) != 2 {
		t.Fatalf("results = %d, want 2", len(out.Results))
	}
	if len(out.Errors) != 1 {
		t.Fatalf("errors = %d, want 1", len(out.Errors))
	}
	if got := out.Errors[0].TypeName(); got != "PartialParsing" {
		t.Errorf("errors[0].TypeName() = %q, want PartialParsing", got)
	}

	mv, ok := out.Results[0].Extra.Metavars["$NAME"]
	if !ok || mv.Start.Offset != 40 || mv.End.Offset != 48 {
		t.Errorf("metavar $NAME = %+v (ok=%t), want offsets 40..48", mv, ok)
	}

	trace := out.Results[1].Extra.DataflowTrace
	if trace == nil || trace.TaintSource == nil {
		t.Fatalf("missing dataflow_trace on results[1]: %+v", out.Results[1].Extra)
	}
	srcLoc := trace.TaintSource.DeepestLocation()
	if srcLoc == nil || srcLoc.Path != "src/main.go" || srcLoc.Start.Offset != 84 || srcLoc.End.Offset != 97 {
		t.Errorf("taint_source loc = %+v, want src/main.go 84..97", srcLoc)
	}

	// Invalid JSON returns static_analysis_failed.
	if _, err := semgrep.ParseOutput([]byte("{broken")); err == nil {
		t.Fatal("expected error for invalid JSON")
	} else if code, ok := semgrep.CodeOf(err); !ok || code != semgrep.CodeAnalysisFailed {
		t.Errorf("invalid JSON error code = %q (ok=%t), want %q", code, ok, semgrep.CodeAnalysisFailed)
	}
}

func TestFatalExitIsFailure(t *testing.T) {
	workDir := t.TempDir()
	r := newFakeRunner(t, "fatal_exit", semgrep.NoopAuditor{})
	res, err := r.Scan(t.Context(), semgrep.ScanRequest{
		ProjectID:        uuid.New(),
		WorkDir:          workDir,
		SourceDir:        workDir,
		BuiltinRulesPath: filepath.Join(workDir, "builtin.yaml"),
		CheckRulesPath:   filepath.Join(workDir, "checks.yaml"),
		RulesDigest:      "abc",
	})
	if res != nil {
		t.Errorf("expected nil ScanResult on fatal exit, got %+v", res)
	}
	code, ok := semgrep.CodeOf(err)
	if !ok || code != semgrep.CodeAnalysisFailed {
		t.Fatalf("Scan error = %v (code=%q), want %q", err, code, semgrep.CodeAnalysisFailed)
	}
}

type recordedEvent struct {
	phase    string
	started  *audit.ToolStartedInput
	finished *audit.ToolFinishedInput
}

type mockAuditor struct {
	mu          sync.Mutex
	events      []recordedEvent
	failOnStart bool
}

func (m *mockAuditor) RecordToolStarted(_ context.Context, in audit.ToolStartedInput) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failOnStart {
		return errors.New("audit store unavailable")
	}
	cp := in
	m.events = append(m.events, recordedEvent{phase: "started", started: &cp})
	return nil
}

func (m *mockAuditor) RecordToolFinished(_ context.Context, in audit.ToolFinishedInput) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := in
	m.events = append(m.events, recordedEvent{phase: "finished", finished: &cp})
	return nil
}

func TestAuditStartThenFinish(t *testing.T) {
	aud := &mockAuditor{}
	workDir := t.TempDir()
	r := newFakeRunner(t, "ok", aud)
	projID := uuid.New()

	res, err := r.Scan(t.Context(), semgrep.ScanRequest{
		ProjectID:        projID,
		WorkDir:          workDir,
		SourceDir:        workDir,
		BuiltinRulesPath: filepath.Join(workDir, "builtin.yaml"),
		CheckRulesPath:   filepath.Join(workDir, "checks.yaml"),
		RulesDigest:      "sha256:deadbeef",
	})
	if err != nil {
		t.Fatalf("Scan unexpected error: %v", err)
	}
	if res.Version != "1.99.0" {
		t.Errorf("version = %q, want 1.99.0", res.Version)
	}

	// Expect 4 events: version started -> version finished -> scan started -> scan finished.
	if len(aud.events) != 4 {
		t.Fatalf("audit events = %d, want 4", len(aud.events))
	}
	wantPhases := []string{"started", "finished", "started", "finished"}
	for i, want := range wantPhases {
		if aud.events[i].phase != want {
			t.Errorf("event[%d].phase = %q, want %q", i, aud.events[i].phase, want)
		}
	}

	scanStart := aud.events[2].started
	scanFinish := aud.events[3].finished
	if scanStart.ProjectID != projID || scanFinish.ProjectID != projID {
		t.Errorf("project ID mismatch")
	}
	if scanStart.InvocationID != scanFinish.InvocationID {
		t.Errorf("invocation ID mismatch: %q vs %q", scanStart.InvocationID, scanFinish.InvocationID)
	}
	if scanStart.Attributes["rules_digest"] != "sha256:deadbeef" {
		t.Errorf("rules_digest = %v, want sha256:deadbeef", scanStart.Attributes["rules_digest"])
	}
	if scanStart.Attributes["tool_version"] != "1.99.0" {
		t.Errorf("tool_version = %v, want 1.99.0", scanStart.Attributes["tool_version"])
	}
	if scanFinish.ExitCode != 0 || scanFinish.TimedOut {
		t.Errorf("scanFinish = %+v, want exit 0, timedOut=false", scanFinish)
	}
	if _, ok := scanFinish.Attributes["findings_count"]; !ok {
		t.Errorf("missing findings_count in finish attributes: %+v", scanFinish.Attributes)
	}
}

func TestAuditFailurePreventsLaunch(t *testing.T) {
	workDir := t.TempDir()
	marker := filepath.Join(workDir, "launched.marker")
	aud := &mockAuditor{failOnStart: true}
	r := newFakeRunner(t, "ok", aud, "WK_FAKE_MARKER="+marker)

	_, err := r.Scan(t.Context(), semgrep.ScanRequest{
		ProjectID:        uuid.New(),
		WorkDir:          workDir,
		SourceDir:        workDir,
		BuiltinRulesPath: filepath.Join(workDir, "builtin.yaml"),
		CheckRulesPath:   filepath.Join(workDir, "checks.yaml"),
		RulesDigest:      "abc",
	})
	code, ok := semgrep.CodeOf(err)
	if !ok || code != semgrep.CodeAnalysisFailed {
		t.Fatalf("Scan error = %v (code=%q), want %q", err, code, semgrep.CodeAnalysisFailed)
	}
	if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("marker file %s exists: subprocess was launched despite audit start failure", marker)
	}
}
