package investigation_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/intake"
	"github.com/sudabon/whiteknight/internal/investigation"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/normalize"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/static"
	"github.com/sudabon/whiteknight/internal/tools/semgrep"
)

// TestHelperProcess serves as a slow fake Semgrep binary for TestCancelDuringStaticAnalysis.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("WK_INV_FAKE_SEMGREP") != "1" {
		return
	}
	args := os.Args
	for i, a := range args {
		if a == "--" {
			args = args[i+1:]
			break
		}
	}
	if len(args) > 0 && args[0] == "--version" {
		fmt.Println("1.99.0")
		os.Exit(0)
	}
	if marker := os.Getenv("WK_INV_STARTED_FILE"); marker != "" {
		_ = os.WriteFile(marker, []byte("started"), 0o600) // #nosec G703 -- Test helper controlled path.
	}
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM)
	select {
	case <-sigCh:
		os.Exit(143)
	case <-time.After(30 * time.Second):
		os.Exit(0)
	}
}

type fakeSources struct {
	dir     string
	openAPI []byte
}

func (f fakeSources) Get(_ context.Context, projectID string) (intake.Source, error) {
	return intake.Source{ProjectID: projectID, Dir: f.dir}, nil
}

func (f fakeSources) OpenOpenAPI(_ context.Context, _ string) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader(string(f.openAPI))), nil
}

func (f fakeSources) OpenSourceZip(_ context.Context, _ string) (io.ReadCloser, error) {
	return nil, errors.New("unused")
}

type stubNormalizer struct {
	fn func(ctx context.Context, projectID string, doc []byte) (*model.CanonicalModel, error)
}

func (s stubNormalizer) Normalize(ctx context.Context, projectID string, doc []byte) (*model.CanonicalModel, error) {
	return s.fn(ctx, projectID, doc)
}

type stubAnalyzer struct {
	fn func(ctx context.Context, projectID uuid.UUID, srcRoot string, m *model.CanonicalModel) (*static.Results, error)
}

func (s stubAnalyzer) Analyze(ctx context.Context, projectID uuid.UUID, srcRoot string, m *model.CanonicalModel) (*static.Results, error) {
	return s.fn(ctx, projectID, srcRoot, m)
}

type stubStaticStore struct {
	fn func(ctx context.Context, projectID uuid.UUID, res *static.Results) (bool, error)
}

func (s stubStaticStore) SaveResults(ctx context.Context, projectID uuid.UUID, res *static.Results) (bool, error) {
	return s.fn(ctx, projectID, res)
}

type stubCandStore struct {
	fn func(ctx context.Context, projectID uuid.UUID, cands []checks.Candidate, rejected []static.Warning) (bool, error)
}

func (s stubCandStore) SaveCandidates(ctx context.Context, projectID uuid.UUID, cands []checks.Candidate, rejected []static.Warning) (bool, error) {
	return s.fn(ctx, projectID, cands, rejected)
}

type stubTransitioner struct {
	mu          sync.Mutex
	transitions []project.TransitionRequest
	err         error
}

func (s *stubTransitioner) Transition(_ context.Context, req project.TransitionRequest) (project.Transition, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return project.Transition{}, s.err
	}
	s.transitions = append(s.transitions, req)
	return project.Transition{To: req.To}, nil
}

type stubCheck struct {
	class     model.VulnClass
	proposeFn func(ctx context.Context, m *model.CanonicalModel) ([]checks.Candidate, error)
}

func (c stubCheck) Class() model.VulnClass { return c.class }
func (c stubCheck) Destructive() bool      { return false }
func (c stubCheck) Propose(ctx context.Context, m *model.CanonicalModel) ([]checks.Candidate, error) {
	return c.proposeFn(ctx, m)
}
func (c stubCheck) Plan(context.Context, checks.Candidate, *checks.TargetEnv) ([]checks.PlannedRequest, error) {
	return nil, nil
}
func (c stubCheck) Verify(context.Context, checks.Candidate, *checks.TargetEnv, checks.Sender) (checks.Verdict, checks.Evidence, error) {
	return checks.VerdictInconclusive, checks.Evidence{}, nil
}

type stubPostStep struct {
	name string
	fn   func(ctx context.Context, in investigation.PostStepInput) error
}

func (s stubPostStep) Name() string { return s.name }
func (s stubPostStep) Run(ctx context.Context, in investigation.PostStepInput) error {
	return s.fn(ctx, in)
}

func TestPipelineStageOrder(t *testing.T) {
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stages []string
	rec := func(s string) { stages = append(stages, s) }

	reg, err := checks.NewRegistry(
		stubCheck{
			class: model.ClassBOLA,
			proposeFn: func(_ context.Context, m *model.CanonicalModel) ([]checks.Candidate, error) {
				rec("propose:bola")
				if len(m.DataFlows) != 1 || m.Endpoints[0].Handler == nil {
					t.Errorf("Propose did not receive enriched model: %+v", m)
				}
				return []checks.Candidate{{
					Class:     model.ClassBOLA,
					Endpoint:  model.EndpointRef{ID: "GET /orders/{id}"},
					SourceRef: &model.SourceLocation{File: "main.go", Line: 2},
					Rationale: "bola cand",
					Tentative: model.SeverityHigh,
				}}, nil
			},
		},
		stubCheck{
			class: model.ClassInjection,
			proposeFn: func(_ context.Context, _ *model.CanonicalModel) ([]checks.Candidate, error) {
				rec("propose:injection_sqli")
				return nil, nil
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	trans := &stubTransitioner{}
	p := investigation.NewPipeline(investigation.Deps{
		Projects: trans,
		Sources:  fakeSources{dir: srcDir, openAPI: []byte("openapi: 3.0.3")},
		Normalizer: stubNormalizer{fn: func(_ context.Context, _ string, _ []byte) (*model.CanonicalModel, error) {
			rec("normalize")
			return &model.CanonicalModel{
				Endpoints: []model.Endpoint{{ID: "GET /orders/{id}", Method: "GET", PathTemplate: "/orders/{id}"}},
			}, nil
		}},
		Analyzer: stubAnalyzer{fn: func(_ context.Context, projID uuid.UUID, _ string, m *model.CanonicalModel) (*static.Results, error) {
			rec("static")
			m.Endpoints[0].Handler = &model.SourceLocation{File: "main.go", Line: 2}
			m.DataFlows = []model.DataFlow{{ID: "df1", Class: model.ClassBOLA, EndpointID: "GET /orders/{id}", Sink: model.SourceLocation{File: "main.go", Line: 2}}}
			return &static.Results{Model: m, Run: static.AnalysisRun{ProjectID: projID}}, nil
		}},
		StaticRepo: stubStaticStore{fn: func(_ context.Context, _ uuid.UUID, _ *static.Results) (bool, error) {
			rec("save_model")
			return true, nil
		}},
		CandidateRepo: stubCandStore{fn: func(_ context.Context, _ uuid.UUID, cands []checks.Candidate, _ []static.Warning) (bool, error) {
			rec("save_candidates")
			if len(cands) != 1 {
				t.Errorf("saved candidates = %d, want 1", len(cands))
			}
			return true, nil
		}},
		Registry: reg,
	})

	if err := p.RegisterPostStep(stubPostStep{name: "step-A", fn: func(_ context.Context, _ investigation.PostStepInput) error {
		rec("post:step-A")
		return nil
	}}); err != nil {
		t.Fatal(err)
	}
	if err := p.RegisterPostStep(stubPostStep{name: "step-B", fn: func(_ context.Context, _ investigation.PostStepInput) error {
		rec("post:step-B")
		return nil
	}}); err != nil {
		t.Fatal(err)
	}

	if err := p.Run(t.Context(), uuid.New()); err != nil {
		t.Fatalf("Pipeline.Run: %v", err)
	}

	wantOrder := []string{
		"normalize",
		"static",
		"save_model",
		"propose:bola",
		"propose:injection_sqli",
		"save_candidates",
		"post:step-A",
		"post:step-B",
	}
	if !slices.Equal(stages, wantOrder) {
		t.Fatalf("stage order = %v, want %v", stages, wantOrder)
	}
	if len(trans.transitions) != 1 || trans.transitions[0].To != project.StateAwaitingApproval {
		t.Fatalf("transitions = %+v, want awaiting_approval", trans.transitions)
	}
}

func TestProposePanicIsCheckProposeFailed(t *testing.T) {
	srcDir := t.TempDir()
	reg, err := checks.NewRegistry(stubCheck{
		class: model.ClassBOLA,
		proposeFn: func(_ context.Context, _ *model.CanonicalModel) ([]checks.Candidate, error) {
			panic("unexpected nil dereference")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	trans := &stubTransitioner{}
	p := investigation.NewPipeline(investigation.Deps{
		Projects: trans,
		Sources:  fakeSources{dir: srcDir, openAPI: []byte("openapi: 3.0.3")},
		Normalizer: stubNormalizer{fn: func(_ context.Context, _ string, _ []byte) (*model.CanonicalModel, error) {
			return &model.CanonicalModel{}, nil
		}},
		Analyzer: stubAnalyzer{fn: func(_ context.Context, _ uuid.UUID, _ string, m *model.CanonicalModel) (*static.Results, error) {
			return &static.Results{Model: m}, nil
		}},
		StaticRepo: stubStaticStore{fn: func(_ context.Context, _ uuid.UUID, _ *static.Results) (bool, error) {
			return true, nil
		}},
		CandidateRepo: stubCandStore{fn: func(_ context.Context, _ uuid.UUID, _ []checks.Candidate, _ []static.Warning) (bool, error) {
			return true, nil
		}},
		Registry: reg,
	})

	err = p.Run(t.Context(), uuid.New())
	var invErr *investigation.Error
	if !errors.As(err, &invErr) || invErr.Code != investigation.CodeCheckProposeFailed {
		t.Fatalf("Run error = %v, want check_propose_failed", err)
	}
	if !strings.Contains(invErr.Message, "bola") {
		t.Errorf("message %q should contain check class 'bola'", invErr.Message)
	}
	if len(trans.transitions) != 0 {
		t.Errorf("should not transition to awaiting_approval on panic: %+v", trans.transitions)
	}
}

func TestPostStepFailure(t *testing.T) {
	srcDir := t.TempDir()
	reg, _ := checks.NewRegistry()
	trans := &stubTransitioner{}
	p := investigation.NewPipeline(investigation.Deps{
		Projects: trans,
		Sources:  fakeSources{dir: srcDir, openAPI: []byte("openapi: 3.0.3")},
		Normalizer: stubNormalizer{fn: func(_ context.Context, _ string, _ []byte) (*model.CanonicalModel, error) {
			return &model.CanonicalModel{}, nil
		}},
		Analyzer: stubAnalyzer{fn: func(_ context.Context, _ uuid.UUID, _ string, m *model.CanonicalModel) (*static.Results, error) {
			return &static.Results{Model: m}, nil
		}},
		StaticRepo: stubStaticStore{fn: func(_ context.Context, _ uuid.UUID, _ *static.Results) (bool, error) {
			return true, nil
		}},
		CandidateRepo: stubCandStore{fn: func(_ context.Context, _ uuid.UUID, _ []checks.Candidate, _ []static.Warning) (bool, error) {
			return true, nil
		}},
		Registry: reg,
	})
	if err := p.RegisterPostStep(stubPostStep{
		name: "plan_generator",
		fn: func(_ context.Context, _ investigation.PostStepInput) error {
			return errors.New("boom")
		},
	}); err != nil {
		t.Fatal(err)
	}

	err := p.Run(t.Context(), uuid.New())
	var invErr *investigation.Error
	if !errors.As(err, &invErr) || invErr.Code != investigation.CodePostStepFailed {
		t.Fatalf("Run error = %v, want post_step_failed", err)
	}
	if !strings.Contains(invErr.Message, "plan_generator") {
		t.Errorf("message %q should include step name", invErr.Message)
	}
	if len(trans.transitions) != 0 {
		t.Errorf("must not transition to awaiting_approval after PostStep failure")
	}
}

func TestDuplicatePostStepName(t *testing.T) {
	p := investigation.NewPipeline(investigation.Deps{})
	s := stubPostStep{name: "plan_gen", fn: func(context.Context, investigation.PostStepInput) error { return nil }}
	if err := p.RegisterPostStep(s); err != nil {
		t.Fatalf("first RegisterPostStep failed: %v", err)
	}
	if err := p.RegisterPostStep(s); err == nil {
		t.Fatal("expected error for duplicate PostStep name")
	}
}

func TestFailureMessageSanitized(t *testing.T) {
	srcDir := "/var/lib/whiteknight/sources/proj-123"
	workDir := "/tmp/wk-static-999"
	rawErr := fmt.Errorf("failed reading %s/main.go while staging into %s/src/main.go", srcDir, workDir)
	mapped := investigation.MapFailure(investigation.StageStatic, rawErr, srcDir, workDir)
	if strings.Contains(mapped.Message, srcDir) || strings.Contains(mapped.Message, workDir) {
		t.Fatalf("sanitized message leaked internal paths: %q", mapped.Message)
	}
	if !strings.Contains(mapped.Message, "<src>") || !strings.Contains(mapped.Message, "<work>") {
		t.Errorf("expected <src> and <work> placeholders in %q", mapped.Message)
	}
}

func TestFailureCodeMapping(t *testing.T) {
	cases := []struct {
		name  string
		stage investigation.Stage
		err   error
		want  string
	}{
		{
			name:  "openapi_invalid",
			stage: investigation.StageNormalize,
			err:   &normalize.Error{Code: normalize.CodeParseError, Message: "bad yaml"},
			want:  investigation.CodeOpenAPIInvalid,
		},
		{
			name:  "normalization_failed_non_input",
			stage: investigation.StageNormalize,
			err:   errors.New("unexpected normalizer error"),
			want:  investigation.CodeNormalizationFailed,
		},
		{
			name:  "static_analyzer_unavailable",
			stage: investigation.StageStatic,
			err:   &semgrep.Error{Code: semgrep.CodeAnalyzerUnavailable, Message: "missing"},
			want:  investigation.CodeStaticAnalyzerUnavailable,
		},
		{
			name:  "static_analysis_timeout",
			stage: investigation.StageStatic,
			err:   &semgrep.Error{Code: semgrep.CodeAnalysisTimeout, Message: "timeout"},
			want:  investigation.CodeStaticAnalysisTimeout,
		},
		{
			name:  "static_analysis_failed",
			stage: investigation.StageStatic,
			err:   &semgrep.Error{Code: semgrep.CodeAnalysisFailed, Message: "exit 2"},
			want:  investigation.CodeStaticAnalysisFailed,
		},
		{
			name:  "check_propose_failed",
			stage: investigation.StagePropose,
			err:   errors.New("propose err"),
			want:  investigation.CodeCheckProposeFailed,
		},
		{
			name:  "post_step_failed",
			stage: investigation.StagePostStep,
			err:   errors.New("step err"),
			want:  investigation.CodePostStepFailed,
		},
		{
			name:  "internal_error",
			stage: investigation.StageInternal,
			err:   errors.New("db err"),
			want:  investigation.CodeInternalError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := investigation.MapFailure(tc.stage, tc.err, "", "")
			if got == nil || got.Code != tc.want {
				t.Errorf("MapFailure(%s) = %+v, want code %q", tc.name, got, tc.want)
			}
		})
	}
}

func TestCancelDuringStaticAnalysis(t *testing.T) {
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	startedFile := filepath.Join(t.TempDir(), "started")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	compiled, err := static.CompileBuiltinAndProviders(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultStaticAnalysis()
	runner := &semgrep.Runner{
		BinaryPath:      exe,
		MinVersion:      "1.99.0",
		Timeout:         30 * time.Second,
		FileTimeout:     10 * time.Second,
		MaxMemoryMB:     512,
		MaxOutputBytes:  1 << 20,
		MaxTargetBytes:  1 << 20,
		Jobs:            1,
		WaitDelay:       300 * time.Millisecond,
		Auditor:         semgrep.NoopAuditor{},
		ExtraArgsPrefix: []string{"-test.run=TestHelperProcess", "--"},
		ExtraEnv:        []string{"WK_INV_FAKE_SEMGREP=1", "WK_INV_STARTED_FILE=" + startedFile},
	}
	analyzer := static.NewAnalyzer(cfg, runner, compiled)

	var proposeCalled atomic.Bool
	reg, _ := checks.NewRegistry(stubCheck{
		class: model.ClassBOLA,
		proposeFn: func(_ context.Context, _ *model.CanonicalModel) ([]checks.Candidate, error) {
			proposeCalled.Store(true)
			return nil, nil
		},
	})
	trans := &stubTransitioner{}
	p := investigation.NewPipeline(investigation.Deps{
		Projects: trans,
		Sources:  fakeSources{dir: srcDir, openAPI: []byte("openapi: 3.0.3")},
		Normalizer: stubNormalizer{fn: func(_ context.Context, _ string, _ []byte) (*model.CanonicalModel, error) {
			return &model.CanonicalModel{}, nil
		}},
		Analyzer: analyzer,
		StaticRepo: stubStaticStore{fn: func(_ context.Context, _ uuid.UUID, _ *static.Results) (bool, error) {
			return true, nil
		}},
		CandidateRepo: stubCandStore{fn: func(_ context.Context, _ uuid.UUID, _ []checks.Candidate, _ []static.Warning) (bool, error) {
			return true, nil
		}},
		Registry: reg,
	})

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- p.Run(ctx, uuid.New())
	}()

	// Wait until fake Semgrep is running.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(startedFile); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancelStart := time.Now()
	cancel()

	select {
	case runErr := <-done:
		if time.Since(cancelStart) > 5*time.Second {
			t.Fatalf("cancel took longer than 5s: %s", time.Since(cancelStart))
		}
		if !errors.Is(runErr, context.Canceled) {
			t.Fatalf("Run error = %v, want context.Canceled", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Pipeline did not stop within 5s after cancel")
	}
	if proposeCalled.Load() {
		t.Fatal("Propose was called despite cancellation during static analysis")
	}
	if len(trans.transitions) != 0 {
		t.Fatalf("transitions occurred after cancel: %+v", trans.transitions)
	}
}

func TestCancelDuringPostStep(t *testing.T) {
	srcDir := t.TempDir()
	reg, _ := checks.NewRegistry()
	trans := &stubTransitioner{}
	p := investigation.NewPipeline(investigation.Deps{
		Projects: trans,
		Sources:  fakeSources{dir: srcDir, openAPI: []byte("openapi: 3.0.3")},
		Normalizer: stubNormalizer{fn: func(_ context.Context, _ string, _ []byte) (*model.CanonicalModel, error) {
			return &model.CanonicalModel{}, nil
		}},
		Analyzer: stubAnalyzer{fn: func(_ context.Context, _ uuid.UUID, _ string, m *model.CanonicalModel) (*static.Results, error) {
			return &static.Results{Model: m}, nil
		}},
		StaticRepo: stubStaticStore{fn: func(_ context.Context, _ uuid.UUID, _ *static.Results) (bool, error) {
			return true, nil
		}},
		CandidateRepo: stubCandStore{fn: func(_ context.Context, _ uuid.UUID, _ []checks.Candidate, _ []static.Warning) (bool, error) {
			return true, nil
		}},
		Registry: reg,
	})

	step1Entered := make(chan struct{})
	var step2Called atomic.Bool
	_ = p.RegisterPostStep(stubPostStep{
		name: "step1",
		fn: func(ctx context.Context, _ investigation.PostStepInput) error {
			close(step1Entered)
			<-ctx.Done()
			return ctx.Err()
		},
	})
	_ = p.RegisterPostStep(stubPostStep{
		name: "step2",
		fn: func(_ context.Context, _ investigation.PostStepInput) error {
			step2Called.Store(true)
			return nil
		},
	})

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- p.Run(ctx, uuid.New())
	}()

	<-step1Entered
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run error = %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for PostStep cancel")
	}
	if step2Called.Load() {
		t.Fatal("step2 was executed after cancel during step1")
	}
	if len(trans.transitions) != 0 {
		t.Fatalf("project transitioned despite cancel during PostStep: %+v", trans.transitions)
	}
}
