package semgrep

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/config"
)

const (
	toolName            = "semgrep"
	defaultWaitDelay    = 2 * time.Second
	stderrTailLimit     = 64 * 1024
	versionCheckTimeout = 30 * time.Second
	versionOutputLimit  = 64 * 1024
	auditFinishTimeout  = 10 * time.Second
)

// Runner executes Semgrep subprocesses with isolation, bounds, and auditing.
type Runner struct {
	BinaryPath      string
	MinVersion      string
	Timeout         time.Duration
	FileTimeout     time.Duration
	MaxMemoryMB     int
	MaxOutputBytes  int64
	MaxTargetBytes  int64
	Jobs            int
	WaitDelay       time.Duration
	Auditor         Auditor
	ExtraArgsPrefix []string // test-only prefix arguments (e.g. -test.run=TestHelperProcess)
	ExtraEnv        []string // test-only extra env vars (e.g. GO_WANT_HELPER_PROCESS=1)
}

// NewRunner constructs a Runner from config.StaticAnalysis and an Auditor.
func NewRunner(cfg config.StaticAnalysis, auditor Auditor) *Runner {
	if auditor == nil {
		auditor = NoopAuditor{}
	}
	return &Runner{
		BinaryPath:     cfg.SemgrepPath,
		MinVersion:     cfg.SemgrepMinVersion,
		Timeout:        cfg.StaticTimeout,
		FileTimeout:    cfg.StaticFileTimeout,
		MaxMemoryMB:    cfg.StaticMaxMemoryMB,
		MaxOutputBytes: cfg.StaticMaxOutputBytes,
		MaxTargetBytes: cfg.StaticMaxFileBytes,
		Jobs:           cfg.StaticJobs,
		WaitDelay:      defaultWaitDelay,
		Auditor:        auditor,
	}
}

// ScanRequest specifies the inputs for a single isolated Semgrep scan.
type ScanRequest struct {
	ProjectID        uuid.UUID
	WorkDir          string
	SourceDir        string
	BuiltinRulesPath string
	CheckRulesPath   string
	RulesDigest      string
}

// ScanResult holds the parsed Semgrep output and execution metadata.
type ScanResult struct {
	Version    string
	Output     *Output
	Duration   time.Duration
	StderrTail string
}

// CheckVersion runs `semgrep --version`, records audit events, and verifies
// the installed version meets r.MinVersion.
func (r *Runner) CheckVersion(ctx context.Context, projectID uuid.UUID, workDir string) (string, error) {
	args := []string{"--version"}
	invID := uuid.NewString()
	if err := r.recordStart(ctx, projectID, invID, workDir, args, map[string]any{
		"operation": "version",
	}); err != nil {
		return "", &Error{
			Code:    CodeAnalysisFailed,
			Message: "failed to record tool start audit event",
			Err:     err,
		}
	}

	res, startErr := r.execProcess(ctx, workDir, args, versionCheckTimeout, versionOutputLimit)
	if startErr != nil {
		r.recordFinish(ctx, projectID, invID, -1, res.duration, false, false, map[string]any{
			"operation": "version",
		})
		if errors.Is(startErr, exec.ErrNotFound) || errors.Is(startErr, os.ErrNotExist) || errors.Is(startErr, syscall.ENOENT) {
			return "", &Error{
				Code:    CodeAnalyzerUnavailable,
				Message: "semgrep binary not found",
				Err:     startErr,
			}
		}
		return "", &Error{
			Code:    CodeAnalyzerUnavailable,
			Message: "semgrep binary could not be executed",
			Err:     startErr,
		}
	}

	versionStr := ""
	parsed, parseErr := ParseVersion(string(res.stdout))
	if parseErr == nil {
		versionStr = parsed.String()
	}

	attrs := map[string]any{"operation": "version"}
	if versionStr != "" {
		attrs["tool_version"] = versionStr
	}
	r.recordFinish(ctx, projectID, invID, res.exitCode, res.duration, res.timedOut, res.killed, attrs)

	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if res.exitCode != 0 || parseErr != nil {
		return "", &Error{
			Code:    CodeAnalyzerUnavailable,
			Message: "failed to determine semgrep version",
			Err:     parseErr,
		}
	}
	if r.MinVersion != "" {
		minVer, err := ParseVersion(r.MinVersion)
		if err != nil {
			return "", &Error{
				Code:    CodeAnalyzerUnavailable,
				Message: "invalid configured minimum semgrep version",
				Err:     err,
			}
		}
		if CompareVersion(parsed, minVer) < 0 {
			return "", &Error{
				Code:    CodeAnalyzerUnavailable,
				Message: fmt.Sprintf("semgrep version %s is older than required minimum %s", parsed.String(), minVer.String()),
			}
		}
	}
	return parsed.String(), nil
}

// Scan verifies Semgrep availability, runs a single isolated scan with both
// rule files, audits launch and completion, and parses the JSON output.
func (r *Runner) Scan(ctx context.Context, req ScanRequest) (*ScanResult, error) {
	version, err := r.CheckVersion(ctx, req.ProjectID, req.WorkDir)
	if err != nil {
		return nil, err
	}

	args := BuildArgs(ScanArgsOptions{
		BuiltinRulesPath: req.BuiltinRulesPath,
		CheckRulesPath:   req.CheckRulesPath,
		SourceDir:        req.SourceDir,
		FileTimeout:      r.FileTimeout,
		MaxMemoryMB:      r.MaxMemoryMB,
		MaxTargetBytes:   r.MaxTargetBytes,
		Jobs:             r.Jobs,
	})

	invID := uuid.NewString()
	startAttrs := map[string]any{
		"operation":    "scan",
		"tool_version": version,
		"rules_digest": req.RulesDigest,
	}
	if err := r.recordStart(ctx, req.ProjectID, invID, req.WorkDir, args, startAttrs); err != nil {
		return nil, &Error{
			Code:    CodeAnalysisFailed,
			Message: "failed to record tool start audit event",
			Err:     err,
		}
	}

	timeout := r.Timeout
	if timeout <= 0 {
		timeout = config.DefaultStaticTimeout
	}
	maxOut := r.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = config.DefaultStaticMaxOutputBytes
	}

	res, startErr := r.execProcess(ctx, req.WorkDir, args, timeout, maxOut)
	if startErr != nil {
		r.recordFinish(ctx, req.ProjectID, invID, -1, res.duration, false, false, map[string]any{
			"operation":      "scan",
			"tool_version":   version,
			"rules_digest":   req.RulesDigest,
			"findings_count": 0,
		})
		if errors.Is(startErr, exec.ErrNotFound) || errors.Is(startErr, os.ErrNotExist) {
			return nil, &Error{
				Code:    CodeAnalyzerUnavailable,
				Message: "semgrep binary not found",
				Err:     startErr,
			}
		}
		return nil, &Error{
			Code:    CodeAnalysisFailed,
			Message: "failed to launch semgrep process",
			Err:     startErr,
		}
	}

	var parsedOut *Output
	var parseErr error
	if !res.timedOut && !res.outputExceeded && !res.parentCancelled && res.exitCode == 0 {
		parsedOut, parseErr = ParseOutput(res.stdout)
	}

	findingsCount := 0
	if parsedOut != nil {
		findingsCount = len(parsedOut.Results)
	}
	r.recordFinish(ctx, req.ProjectID, invID, res.exitCode, res.duration, res.timedOut, res.killed, map[string]any{
		"operation":      "scan",
		"tool_version":   version,
		"rules_digest":   req.RulesDigest,
		"findings_count": findingsCount,
	})

	if res.parentCancelled || ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if res.timedOut {
		return nil, &Error{
			Code:    CodeAnalysisTimeout,
			Message: fmt.Sprintf("semgrep exceeded overall time limit of %s", timeout),
		}
	}
	if res.outputExceeded {
		return nil, &Error{
			Code:    CodeAnalysisFailed,
			Message: fmt.Sprintf("semgrep stdout exceeded limit of %d bytes", maxOut),
		}
	}
	if res.exitCode != 0 {
		return nil, &Error{
			Code:    CodeAnalysisFailed,
			Message: fmt.Sprintf("semgrep exited with non-zero code %d", res.exitCode),
		}
	}
	if parseErr != nil {
		return nil, parseErr
	}

	return &ScanResult{
		Version:    version,
		Output:     parsedOut,
		Duration:   res.duration,
		StderrTail: res.stderrTail,
	}, nil
}

// Validate runs offline strict Semgrep validation on a local rules file under
// the same isolated environment and resource limits.
func (r *Runner) Validate(ctx context.Context, workDir, rulesPath string) error {
	probeDir := workDir + "/validate_probe"
	if err := os.MkdirAll(probeDir, 0o700); err != nil {
		return &Error{Code: CodeAnalysisFailed, Message: "create validation probe dir", Err: err}
	}
	probes := map[string]string{
		"probe.go": "package probe\nfunc f() {}\n",
		"probe.js": "function f() {}\n",
		"probe.ts": "function f(): void {}\n",
		"probe.py": "def f():\n    pass\n",
	}
	for name, content := range probes {
		if err := os.WriteFile(probeDir+"/"+name, []byte(content), 0o600); err != nil {
			return &Error{Code: CodeAnalysisFailed, Message: "write validation probe", Err: err}
		}
	}

	args := BuildValidateArgs(rulesPath, probeDir)
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	maxOut := r.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = 4 << 20
	}
	res, startErr := r.execProcess(ctx, workDir, args, timeout, maxOut)
	if startErr != nil {
		if errors.Is(startErr, exec.ErrNotFound) || errors.Is(startErr, os.ErrNotExist) {
			return &Error{Code: CodeAnalyzerUnavailable, Message: "semgrep binary not found", Err: startErr}
		}
		return &Error{Code: CodeAnalysisFailed, Message: "failed to launch semgrep validation", Err: startErr}
	}
	if res.timedOut {
		return &Error{Code: CodeAnalysisTimeout, Message: "semgrep validation timed out"}
	}
	if res.exitCode != 0 {
		return &Error{
			Code:    CodeAnalysisFailed,
			Message: fmt.Sprintf("semgrep rule validation failed (exit %d): %s", res.exitCode, string(res.stdout)),
		}
	}
	if parsed, err := ParseOutput(res.stdout); err == nil && len(parsed.Errors) > 0 {
		return &Error{
			Code:    CodeAnalysisFailed,
			Message: fmt.Sprintf("semgrep rule validation reported errors: %s", parsed.Errors[0].Message),
		}
	}
	return nil
}

func (r *Runner) recordStart(ctx context.Context, projectID uuid.UUID, invID, workDir string, args []string, attrs map[string]any) error {
	if r.Auditor == nil {
		return nil
	}
	return r.Auditor.RecordToolStarted(ctx, audit.ToolStartedInput{
		ProjectID:    projectID,
		Actor:        audit.System(),
		InvocationID: invID,
		Tool:         toolName,
		Args:         args,
		WorkDir:      workDir,
		Attributes:   attrs,
	})
}

func (r *Runner) recordFinish(ctx context.Context, projectID uuid.UUID, invID string, exitCode int, dur time.Duration, timedOut, killed bool, attrs map[string]any) {
	if r.Auditor == nil {
		return
	}
	finCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditFinishTimeout)
	defer cancel()
	_ = r.Auditor.RecordToolFinished(finCtx, audit.ToolFinishedInput{
		ProjectID:    projectID,
		Actor:        audit.System(),
		InvocationID: invID,
		Tool:         toolName,
		ExitCode:     exitCode,
		Duration:     dur,
		TimedOut:     timedOut,
		Killed:       killed,
		Attributes:   attrs,
	})
}

type procResult struct {
	stdout          []byte
	stderrTail      string
	exitCode        int
	duration        time.Duration
	timedOut        bool
	outputExceeded  bool
	parentCancelled bool
	killed          bool
}

func (r *Runner) execProcess(ctx context.Context, workDir string, args []string, timeout time.Duration, maxOutputBytes int64) (procResult, error) {
	bin := r.BinaryPath
	if bin == "" {
		bin = config.DefaultSemgrepPath
	}
	fullArgs := args
	if len(r.ExtraArgsPrefix) > 0 {
		fullArgs = make([]string, 0, len(r.ExtraArgsPrefix)+len(args))
		fullArgs = append(fullArgs, r.ExtraArgsPrefix...)
		fullArgs = append(fullArgs, args...)
	}

	waitDelay := r.WaitDelay
	if waitDelay <= 0 {
		waitDelay = defaultWaitDelay
	}

	// Process group cancellation (SIGTERM -> WaitDelay -> SIGKILL to -pgid) is handled
	// explicitly below so grandchildren are also terminated cleanly.
	cmd := exec.CommandContext(context.Background(), bin, fullArgs...) // #nosec G204 -- Binary path is operator-configured and arguments are fixed by BuildArgs.
	cmd.Dir = workDir
	env := BuildEnv(workDir)
	if len(r.ExtraEnv) > 0 {
		env = append(env, r.ExtraEnv...)
	}
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return procResult{}, fmt.Errorf("create stdout pipe: %w", err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return procResult{}, fmt.Errorf("create stderr pipe: %w", err)
	}

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return procResult{duration: time.Since(start)}, err
	}

	pgid := cmd.Process.Pid
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	var (
		mu              sync.Mutex
		timedOut        bool
		outputExceeded  bool
		parentCancelled bool
		killed          bool
	)

	var stdoutBuf bytes.Buffer
	stderrRing := newTailBuffer(stderrTailLimit)

	var ioWG sync.WaitGroup
	ioWG.Add(2)
	go func() {
		defer ioWG.Done()
		limited := io.LimitReader(stdoutPipe, maxOutputBytes+1)
		n, _ := io.Copy(&stdoutBuf, limited)
		if n > maxOutputBytes {
			mu.Lock()
			outputExceeded = true
			mu.Unlock()
			cancelRun()
		}
	}()
	go func() {
		defer ioWG.Done()
		_, _ = io.Copy(stderrRing, stderrPipe)
	}()

	waitDone := make(chan error, 1)
	go func() {
		ioWG.Wait()
		waitDone <- cmd.Wait()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	var waitErr error
	terminateGroup := func() {
		mu.Lock()
		killed = true
		mu.Unlock()
		_ = syscall.Kill(-pgid, syscall.SIGTERM)

		killTimer := time.NewTimer(waitDelay)
		defer killTimer.Stop()
		select {
		case waitErr = <-waitDone:
		case <-killTimer.C:
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			waitErr = <-waitDone
		}
		// Ensure no detached grandchild lingers in the process group.
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	}

	select {
	case waitErr = <-waitDone:
		// Reap any leftover background grandchildren in the group.
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	case <-timer.C:
		mu.Lock()
		timedOut = true
		mu.Unlock()
		terminateGroup()
	case <-runCtx.Done():
		mu.Lock()
		if !outputExceeded && ctx.Err() != nil {
			parentCancelled = true
		}
		mu.Unlock()
		terminateGroup()
	}

	dur := time.Since(start)
	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}

	mu.Lock()
	res := procResult{
		stdout:          stdoutBuf.Bytes(),
		stderrTail:      stderrRing.String(),
		exitCode:        exitCode,
		duration:        dur,
		timedOut:        timedOut,
		outputExceeded:  outputExceeded,
		parentCancelled: parentCancelled,
		killed:          killed,
	}
	mu.Unlock()
	return res, nil
}

// tailBuffer keeps only the last max bytes written to it.
type tailBuffer struct {
	max int
	buf []byte
}

func newTailBuffer(maxBytes int) *tailBuffer {
	return &tailBuffer{max: maxBytes}
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	if len(p) >= t.max {
		t.buf = append(t.buf[:0], p[len(p)-t.max:]...)
		return len(p), nil
	}
	if len(t.buf)+len(p) > t.max {
		overflow := len(t.buf) + len(p) - t.max
		t.buf = append(t.buf[overflow:], p...)
		return len(p), nil
	}
	t.buf = append(t.buf, p...)
	return len(p), nil
}

func (t *tailBuffer) String() string {
	return string(t.buf)
}
