package verify_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/crypto"
	"github.com/sudabon/whiteknight/internal/jobs"
	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/static"
	"github.com/sudabon/whiteknight/internal/transport"
	"github.com/sudabon/whiteknight/internal/verify"
	"github.com/sudabon/whiteknight/internal/verify/oracle"
)

type verifyHarness struct {
	pool       *pgxpool.Pool
	envelope   *crypto.Envelope
	auditStore *audit.Store
	projectSvc *project.Service
	authSvc    *authctx.Service
	masker     *mask.Masker
	recorder   *audit.Recorder
	gate       *transport.Gate
	staticRepo *static.Repository
	repo       *verify.Repository
	runner     *jobs.Runner
	handler    *verify.Handler
	echo       *echo.Echo
	usageRepo  *llm.UsageRepo
}

type harnessOpts struct {
	checks           []checks.Check
	candidateTimeout time.Duration
	gracePeriod      time.Duration
	llmGateway       llm.Gateway
	auditEnvelope    *crypto.Envelope
	repoEnvelope     *crypto.Envelope
	startRunner      bool
}

func newVerifyHarness(t *testing.T, opts harnessOpts) *verifyHarness {
	t.Helper()
	pool := newPool(t)
	env := newTestEnvelope(t)
	auditEnv := env
	if opts.auditEnvelope != nil {
		auditEnv = opts.auditEnvelope
	}
	repoEnv := env
	if opts.repoEnvelope != nil {
		repoEnv = opts.repoEnvelope
	}

	auditStore := audit.NewStore(auditEnv)
	projectSvc := project.NewService(pool)
	authSvc := authctx.NewService(pool, env, projectSvc, nil)
	masker := mask.New(authSvc)
	recorder := audit.NewRecorder(auditStore, masker)
	authSvc.SetAuditor(recorder)
	projectSvc.AddTransitionHook(audit.NewTransitionHook(recorder))

	gate := transport.NewGate(projectSvc.Repository(), recorder, pool)
	staticRepo := static.NewRepository(pool)
	repo := verify.NewRepository(pool, repoEnv, masker)
	usageRepo := llm.NewUsageRepo(pool)

	reg, err := checks.NewRegistry(opts.checks...)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	runner := jobs.NewRunner(pool, projectSvc, jobs.WithConcurrency(2), jobs.WithPollInterval(20*time.Millisecond))
	projectSvc.SetJobCanceller(runner)

	vJob := verify.NewJob(verify.JobDeps{
		Pool:             pool,
		Projects:         projectSvc,
		StaticRepo:       staticRepo,
		AuthContexts:     authSvc,
		Gate:             gate,
		Recorder:         recorder,
		Registry:         reg,
		Repo:             repo,
		LLM:              opts.llmGateway,
		Masker:           masker,
		CandidateTimeout: opts.candidateTimeout,
		GracePeriod:      opts.gracePeriod,
	})
	runner.Register(verify.JobKindVerify, vJob.HandleJob)

	if opts.startRunner {
		ctx, cancel := context.WithCancel(context.Background())
		runner.Start(ctx)
		t.Cleanup(func() {
			cancel()
			_ = runner.Shutdown(5 * time.Second)
		})
	}

	h := verify.NewHandler(pool, projectSvc, runner, repo)
	e := newTestServer(t, pool, h)

	return &verifyHarness{
		pool:       pool,
		envelope:   env,
		auditStore: auditStore,
		projectSvc: projectSvc,
		authSvc:    authSvc,
		masker:     masker,
		recorder:   recorder,
		gate:       gate,
		staticRepo: staticRepo,
		repo:       repo,
		runner:     runner,
		handler:    h,
		echo:       e,
		usageRepo:  usageRepo,
	}
}

func (vh *verifyHarness) startVerify(t *testing.T, projectID uuid.UUID) uuid.UUID {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/projects/"+projectID.String()+"/verify", nil)
	req.Header.Set("Authorization", "Bearer "+testOpToken)
	vh.echo.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /verify = %d %s, want 202", rec.Code, rec.Body.String())
	}
	var resp struct {
		RunID string `json:"run_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal startVerify: %v", err)
	}
	return uuid.MustParse(resp.RunID)
}

func (vh *verifyHarness) waitForState(t *testing.T, projectID uuid.UUID, targets ...project.State) *project.Project {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		p, err := vh.projectSvc.Get(context.Background(), projectID)
		if err != nil {
			t.Fatalf("project.Get: %v", err)
		}
		for _, want := range targets {
			if p.State == want {
				return p
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	p, _ := vh.projectSvc.Get(context.Background(), projectID)
	t.Fatalf("timed out waiting for project state %v (current=%s failure=%+v)", targets, p.State, p.Failure)
	return nil
}

type failingKeyProvider struct{}

func (failingKeyProvider) ActiveKEK() (string, []byte, error) {
	return "", nil, errors.New("kek unavailable")
}
func (failingKeyProvider) KEK(string) ([]byte, error) {
	return nil, errors.New("kek unavailable")
}

func localMeta(srvURL string, rps float64, maxConc int) project.Metadata {
	return project.Metadata{
		Name:                  "verify-job-test",
		StartURL:              srvURL + "/",
		AllowedAPIDomains:     []string{"127.0.0.1"},
		AllowedInternalCIDRs:  []string{"127.0.0.1/32"},
		RateLimitRPS:          rps,
		MaxConcurrency:        maxConc,
		RequestTimeoutSeconds: 10,
	}
}

func simpleCheck(class model.VulnClass, verdict checks.Verdict, reasoning string, urlSuffix string) checks.Check {
	return &fakeCheck{
		class: class,
		verifyFn: func(ctx context.Context, _ checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
			req, err := checks.NewRequest(ctx, checks.PlannedRequest{
				AuthCtx: "anonymous",
				Method:  http.MethodGet,
				URL:     env.BaseURL.String() + urlSuffix,
			})
			if err != nil {
				return checks.VerdictInconclusive, checks.Evidence{}, err
			}
			resp, err := send.Do(ctx, req)
			if err != nil {
				return checks.VerdictInconclusive, checks.Evidence{}, err
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return verdict, checks.Evidence{Reasoning: reasoning}, nil
		},
	}
}

func TestVerifyJob_PlanTamperedAfterStart(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Do NOT start runner yet so we can tamper DB after POST /verify commits!
	vh := newVerifyHarness(t, harnessOpts{
		checks:      []checks.Check{simpleCheck("bola", checks.VerdictNotVulnerable, "ok", "/ok")},
		startRunner: false,
	})

	pid := seedProject(t, vh.pool, vh.projectSvc, localMeta(srv.URL, 50, 4))
	transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
	seedApprovedCandidate(t, vh.pool, pid, "c-1", "bola", "GET /ok", srv.URL,
		[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: srv.URL + "/ok"}}, nil, false, true)

	_ = vh.startVerify(t, pid)

	// Tamper stored plan directly in DB after verify started, before worker picks up the job.
	if _, err := vh.pool.Exec(context.Background(), `
		UPDATE candidate_plans
		SET requests = $2::jsonb
		WHERE project_id = $1 AND candidate_id = 'c-1'`,
		pid, fmt.Sprintf(`[{"auth_ctx":"anonymous","method":"GET","url":%q}]`, srv.URL+"/tampered"),
	); err != nil {
		t.Fatalf("tamper DB: %v", err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	vh.runner.Start(runCtx)
	t.Cleanup(func() {
		cancel()
		_ = vh.runner.Shutdown(5 * time.Second)
	})

	p := vh.waitForState(t, pid, project.StateFailed)
	if hits.Load() != 0 {
		t.Fatalf("target received %d requests, want 0", hits.Load())
	}
	if p.Failure == nil || p.Failure.Code != verify.FailurePlanIntegrityMismatch {
		t.Fatalf("failure = %+v, want code %s", p.Failure, verify.FailurePlanIntegrityMismatch)
	}
}

func TestVerifyJob_CredentialsUnavailable(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	vh := newVerifyHarness(t, harnessOpts{
		checks:      []checks.Check{simpleCheck("bola", checks.VerdictNotVulnerable, "ok", "/ok")},
		startRunner: false,
	})

	pid := seedProject(t, vh.pool, vh.projectSvc, localMeta(srv.URL, 50, 4))
	if _, err := vh.authSvc.Register(context.Background(), pid, "op-1", authctx.RegisterInput{
		Name:   "userA",
		Kind:   authctx.KindBearer,
		Secret: authctx.NewSecretString("tok-userA-secret"),
	}); err != nil {
		t.Fatalf("register authctx: %v", err)
	}
	transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
	seedApprovedCandidate(t, vh.pool, pid, "c-1", "bola", "GET /ok", srv.URL,
		[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: srv.URL + "/ok"}}, nil, false, true)

	_ = vh.startVerify(t, pid)

	// Corrupt stored auth_contexts ciphertext so NewHarness fails decryption.
	if _, err := vh.pool.Exec(context.Background(), `
		UPDATE auth_contexts SET secret_ciphertext = E'\\x010203' WHERE project_id = $1`, pid); err != nil {
		t.Fatalf("corrupt auth_contexts: %v", err)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	vh.runner.Start(runCtx)
	t.Cleanup(func() {
		cancel()
		_ = vh.runner.Shutdown(5 * time.Second)
	})

	p := vh.waitForState(t, pid, project.StateFailed)
	if hits.Load() != 0 {
		t.Fatalf("target received %d requests, want 0", hits.Load())
	}
	if p.Failure == nil || p.Failure.Code != verify.FailureCredentialsUnavailable {
		t.Fatalf("failure = %+v, want code %s", p.Failure, verify.FailureCredentialsUnavailable)
	}
}

func TestVerifyJob_Sequential(t *testing.T) {
	var (
		mu       sync.Mutex
		c1End    time.Time
		c2Start  time.Time
		sequence []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sequence = append(sequence, r.URL.Path)
		if r.URL.Path == "/c2" {
			c2Start = time.Now()
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	chk := &fakeCheck{
		class: model.VulnClass("bola"),
		verifyFn: func(ctx context.Context, c checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
			path := "/c1"
			if c.ID == "c-b" {
				path = "/c2"
			}
			req, _ := checks.NewRequest(ctx, checks.PlannedRequest{
				AuthCtx: "anonymous",
				Method:  http.MethodGet,
				URL:     env.BaseURL.String() + path,
			})
			resp, err := send.Do(ctx, req)
			if err != nil {
				return checks.VerdictInconclusive, checks.Evidence{}, err
			}
			_ = resp.Body.Close()
			if c.ID == "c-a" {
				time.Sleep(150 * time.Millisecond)
				mu.Lock()
				c1End = time.Now()
				mu.Unlock()
			}
			return checks.VerdictNotVulnerable, checks.Evidence{Reasoning: "ok"}, nil
		},
	}

	vh := newVerifyHarness(t, harnessOpts{checks: []checks.Check{chk}, startRunner: true})
	pid := seedProject(t, vh.pool, vh.projectSvc, localMeta(srv.URL, 50, 4))
	transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
	seedApprovedCandidate(t, vh.pool, pid, "c-b", "bola", "GET /c2", srv.URL,
		[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: srv.URL + "/c2"}}, nil, false, true)
	seedApprovedCandidate(t, vh.pool, pid, "c-a", "bola", "GET /c1", srv.URL,
		[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: srv.URL + "/c1"}}, nil, false, true)

	_ = vh.startVerify(t, pid)
	vh.waitForState(t, pid, project.StateReporting)

	mu.Lock()
	defer mu.Unlock()
	if len(sequence) != 2 || sequence[0] != "/c1" || sequence[1] != "/c2" {
		t.Fatalf("sequence = %v, want [/c1 /c2]", sequence)
	}
	if !c2Start.After(c1End) {
		t.Fatalf("expected c-b first send (%v) after c-a end (%v)", c2Start, c1End)
	}
}

func TestVerifyJob_Timeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	stallChk := &fakeCheck{
		class: model.VulnClass("bola"),
		verifyFn: func(ctx context.Context, _ checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
			req, _ := checks.NewRequest(ctx, checks.PlannedRequest{
				AuthCtx: "anonymous",
				Method:  http.MethodGet,
				URL:     env.BaseURL.String() + "/stall",
			})
			resp, err := send.Do(ctx, req)
			if err == nil {
				_ = resp.Body.Close()
			}
			// Stall until context expires.
			<-ctx.Done()
			return checks.VerdictInconclusive, checks.Evidence{}, ctx.Err()
		},
	}
	fastChk := simpleCheck("sqli", checks.VerdictNotVulnerable, "fast ok", "/fast")

	vh := newVerifyHarness(t, harnessOpts{
		checks:           []checks.Check{stallChk, fastChk},
		candidateTimeout: 2 * time.Second,
		gracePeriod:      500 * time.Millisecond,
		startRunner:      true,
	})
	pid := seedProject(t, vh.pool, vh.projectSvc, localMeta(srv.URL, 50, 4))
	transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
	seedApprovedCandidate(t, vh.pool, pid, "c-1", "bola", "GET /stall", srv.URL,
		[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: srv.URL + "/stall"}}, nil, false, true)
	seedApprovedCandidate(t, vh.pool, pid, "c-2", "sqli", "GET /fast", srv.URL,
		[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: srv.URL + "/fast"}}, nil, false, true)

	start := time.Now()
	_ = vh.startVerify(t, pid)
	vh.waitForState(t, pid, project.StateReporting)
	elapsed := time.Since(start)
	if elapsed < 1800*time.Millisecond || elapsed > 4500*time.Millisecond {
		t.Fatalf("elapsed = %s, want ~2s", elapsed)
	}

	findings, err := vh.repo.ListFindings(context.Background(), pid, nil)
	if err != nil || len(findings) != 2 {
		t.Fatalf("findings = (%d, %v), want 2", len(findings), err)
	}
	if findings[0].Verdict != "inconclusive" || findings[0].ReasonCode == nil || *findings[0].ReasonCode != verify.ReasonVerifyTimeout {
		t.Fatalf("c-1 finding = %+v, want inconclusive/verify_timeout", findings[0])
	}
	if findings[1].Verdict != "not_vulnerable" {
		t.Fatalf("c-2 finding = %+v, want not_vulnerable", findings[1])
	}
}

func TestVerifyJob_PanicContinues(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	panicChk := &fakeCheck{
		class: model.VulnClass("bola"),
		verifyFn: func(ctx context.Context, _ checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
			req, _ := checks.NewRequest(ctx, checks.PlannedRequest{
				AuthCtx: "anonymous",
				Method:  http.MethodGet,
				URL:     env.BaseURL.String() + "/panic",
			})
			resp, err := send.Do(ctx, req)
			if err == nil {
				_ = resp.Body.Close()
			}
			panic("boom inside check")
		},
	}
	okChk := simpleCheck("sqli", checks.VerdictVulnerable, "confirmed sqli", "/ok")

	vh := newVerifyHarness(t, harnessOpts{checks: []checks.Check{panicChk, okChk}, startRunner: true})
	pid := seedProject(t, vh.pool, vh.projectSvc, localMeta(srv.URL, 50, 4))
	transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
	seedApprovedCandidate(t, vh.pool, pid, "c-1", "bola", "GET /panic", srv.URL,
		[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: srv.URL + "/panic"}}, nil, false, true)
	seedApprovedCandidate(t, vh.pool, pid, "c-2", "sqli", "GET /ok", srv.URL,
		[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: srv.URL + "/ok"}}, nil, false, true)

	_ = vh.startVerify(t, pid)
	vh.waitForState(t, pid, project.StateReporting)

	findings, err := vh.repo.ListFindings(context.Background(), pid, nil)
	if err != nil || len(findings) != 2 {
		t.Fatalf("findings = (%d, %v), want 2", len(findings), err)
	}
	if findings[0].Verdict != "inconclusive" || findings[0].ReasonCode == nil || *findings[0].ReasonCode != verify.ReasonVerifyError || findings[0].ExchangeCount != 1 {
		t.Fatalf("c-1 finding = %+v, want inconclusive/verify_error with 1 exchange", findings[0])
	}
	if findings[1].Verdict != "vulnerable" {
		t.Fatalf("c-2 finding = %+v, want vulnerable", findings[1])
	}
}

func TestVerifyJob_CheckUnavailable(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Only register sqli; bola is NOT registered.
	vh := newVerifyHarness(t, harnessOpts{
		checks:      []checks.Check{simpleCheck("sqli", checks.VerdictNotVulnerable, "ok", "/ok")},
		startRunner: true,
	})
	pid := seedProject(t, vh.pool, vh.projectSvc, localMeta(srv.URL, 50, 4))
	transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
	seedApprovedCandidate(t, vh.pool, pid, "c-1", "bola", "GET /missing", srv.URL,
		[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: srv.URL + "/missing"}}, nil, false, true)
	seedApprovedCandidate(t, vh.pool, pid, "c-2", "sqli", "GET /ok", srv.URL,
		[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: srv.URL + "/ok"}}, nil, false, true)

	_ = vh.startVerify(t, pid)
	vh.waitForState(t, pid, project.StateReporting)

	if hits.Load() != 1 {
		t.Fatalf("target hits = %d, want 1 (only c-2)", hits.Load())
	}
	findings, err := vh.repo.ListFindings(context.Background(), pid, nil)
	if err != nil || len(findings) != 2 {
		t.Fatalf("findings = (%d, %v), want 2", len(findings), err)
	}
	if findings[0].Verdict != "inconclusive" || findings[0].ReasonCode == nil || *findings[0].ReasonCode != verify.ReasonCheckUnavailable || findings[0].ExchangeCount != 0 {
		t.Fatalf("c-1 finding = %+v, want inconclusive/check_unavailable/0 exchanges", findings[0])
	}
	if findings[1].Verdict != "not_vulnerable" {
		t.Fatalf("c-2 finding = %+v, want not_vulnerable", findings[1])
	}
}

func TestVerifyJob_ContractViolation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	rogueChk := &fakeCheck{
		class: model.VulnClass("bola"),
		verifyFn: func(ctx context.Context, _ checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
			req, _ := checks.NewRequest(ctx, checks.PlannedRequest{
				AuthCtx: "anonymous",
				Method:  http.MethodGet,
				URL:     env.BaseURL.String() + "/unplanned",
			})
			if resp, sendErr := send.Do(ctx, req); sendErr == nil && resp != nil {
				_ = resp.Body.Close()
			}
			return checks.VerdictVulnerable, checks.Evidence{Reasoning: "claimed"}, nil
		},
	}

	vh := newVerifyHarness(t, harnessOpts{checks: []checks.Check{rogueChk}, startRunner: true})
	pid := seedProject(t, vh.pool, vh.projectSvc, localMeta(srv.URL, 50, 4))
	transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
	seedApprovedCandidate(t, vh.pool, pid, "c-1", "bola", "GET /planned", srv.URL,
		[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: srv.URL + "/planned"}}, nil, false, true)

	_ = vh.startVerify(t, pid)
	vh.waitForState(t, pid, project.StateReporting)

	findings, err := vh.repo.ListFindings(context.Background(), pid, nil)
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings = (%d, %v), want 1", len(findings), err)
	}
	if findings[0].Verdict != "inconclusive" || findings[0].ReasonCode == nil || *findings[0].ReasonCode != verify.ReasonContractViolation {
		t.Fatalf("finding = %+v, want inconclusive/contract_violation", findings[0])
	}
}

func TestVerdictMapping(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		v, code, reason := verify.MapVerdict(checks.VerifyResult{}, context.DeadlineExceeded, true)
		if v != checks.VerdictInconclusive || code == nil || *code != verify.ReasonVerifyTimeout || reason == "" {
			t.Fatalf("got (%s, %v, %q)", v, code, reason)
		}
	})
	t.Run("error_hides_internal_message", func(t *testing.T) {
		v, code, reason := verify.MapVerdict(checks.VerifyResult{}, errors.New("sql: secret connection string"), false)
		if v != checks.VerdictInconclusive || code == nil || *code != verify.ReasonVerifyError || strings.Contains(reason, "secret") {
			t.Fatalf("got (%s, %v, %q)", v, code, reason)
		}
	})
	t.Run("contract_violation", func(t *testing.T) {
		res := checks.VerifyResult{
			Verdict:    checks.VerdictInconclusive,
			Violations: []string{"unplanned"},
			Evidence:   checks.Evidence{Reasoning: "violation note"},
		}
		v, code, _ := verify.MapVerdict(res, nil, false)
		if v != checks.VerdictInconclusive || code == nil || *code != verify.ReasonContractViolation {
			t.Fatalf("got (%s, %v)", v, code)
		}
	})
	t.Run("normal_vulnerable_has_nil_reason_code", func(t *testing.T) {
		res := checks.VerifyResult{
			Verdict:  checks.VerdictVulnerable,
			Evidence: checks.Evidence{Reasoning: "proven"},
		}
		v, code, reason := verify.MapVerdict(res, nil, false)
		if v != checks.VerdictVulnerable || code != nil || reason != "proven" {
			t.Fatalf("got (%s, %v, %q)", v, code, reason)
		}
	})
}

func TestVerifyJob_CancelStopsSending(t *testing.T) {
	var (
		firstStarted = make(chan struct{})
		once         sync.Once
		afterCancel  atomic.Int32
		cancelled    atomic.Bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(firstStarted) })
		if cancelled.Load() {
			afterCancel.Add(1)
		}
		select {
		case <-time.After(2 * time.Second):
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	reqs := make([]checks.PlannedRequest, 10)
	for i := range reqs {
		reqs[i] = checks.PlannedRequest{
			AuthCtx: "anonymous",
			Method:  http.MethodGet,
			URL:     fmt.Sprintf("%s/slow/%d", srv.URL, i),
		}
	}

	slowChk := &fakeCheck{
		class: model.VulnClass("bola"),
		verifyFn: func(ctx context.Context, _ checks.Candidate, _ *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
			for _, pr := range reqs {
				req, _ := checks.NewRequest(ctx, pr)
				resp, err := send.Do(ctx, req)
				if err != nil {
					return checks.VerdictInconclusive, checks.Evidence{}, err
				}
				_ = resp.Body.Close()
			}
			return checks.VerdictNotVulnerable, checks.Evidence{Reasoning: "done"}, nil
		},
	}

	vh := newVerifyHarness(t, harnessOpts{checks: []checks.Check{slowChk}, startRunner: true})
	pid := seedProject(t, vh.pool, vh.projectSvc, localMeta(srv.URL, 50, 4))
	transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
	seedApprovedCandidate(t, vh.pool, pid, "c-1", "bola", "GET /slow", srv.URL, reqs, nil, false, true)

	_ = vh.startVerify(t, pid)

	select {
	case <-firstStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for first target request")
	}

	if _, err := vh.projectSvc.Cancel(context.Background(), pid, "op-1"); err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	cancelled.Store(true)

	// Wait for the job row to settle.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var status string
		_ = vh.pool.QueryRow(context.Background(), `SELECT status FROM jobs WHERE project_id = $1`, pid).Scan(&status)
		if status == string(jobs.StatusCancelled) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)

	if afterCancel.Load() != 0 {
		t.Fatalf("target received %d new requests after cancel, want 0", afterCancel.Load())
	}
	p, _ := vh.projectSvc.Get(context.Background(), pid)
	if p.State != project.StateCancelled {
		t.Fatalf("project state = %s, want cancelled", p.State)
	}
	var findingCount int
	_ = vh.pool.QueryRow(context.Background(), `SELECT COUNT(*) FROM findings WHERE project_id = $1`, pid).Scan(&findingCount)
	if findingCount != 0 {
		t.Fatalf("findings count = %d, want 0 after cancel", findingCount)
	}
}

func TestVerifyJob_AuditUnavailable(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Use a normal envelope for setup, then build a Gate/Recorder with a broken audit envelope
	// so state transitions succeed during setup, while Gate's RecordScopeDecision fails during verify!
	pool := newPool(t)
	env := newTestEnvelope(t)
	goodAuditStore := audit.NewStore(env)
	projectSvc := project.NewService(pool)
	authSvc := authctx.NewService(pool, env, projectSvc, nil)
	masker := mask.New(authSvc)
	goodRecorder := audit.NewRecorder(goodAuditStore, masker)
	authSvc.SetAuditor(goodRecorder)
	projectSvc.AddTransitionHook(audit.NewTransitionHook(goodRecorder))

	brokenAuditStore := audit.NewStore(crypto.NewEnvelope(failingKeyProvider{}))
	brokenRecorder := audit.NewRecorder(brokenAuditStore, masker)
	gate := transport.NewGate(projectSvc.Repository(), brokenRecorder, pool)
	repo := verify.NewRepository(pool, env, masker)
	reg, _ := checks.NewRegistry(simpleCheck("bola", checks.VerdictNotVulnerable, "ok", "/ok"))

	runner := jobs.NewRunner(pool, projectSvc, jobs.WithConcurrency(1), jobs.WithPollInterval(20*time.Millisecond))
	projectSvc.SetJobCanceller(runner)
	vJob := verify.NewJob(verify.JobDeps{
		Pool:         pool,
		Projects:     projectSvc,
		AuthContexts: authSvc,
		Gate:         gate,
		Recorder:     brokenRecorder,
		Registry:     reg,
		Repo:         repo,
		Masker:       masker,
	})
	runner.Register(verify.JobKindVerify, vJob.HandleJob)
	runCtx, cancel := context.WithCancel(context.Background())
	runner.Start(runCtx)
	t.Cleanup(func() {
		cancel()
		_ = runner.Shutdown(5 * time.Second)
	})

	h := verify.NewHandler(pool, projectSvc, runner, repo)
	e := newTestServer(t, pool, h)

	pid := seedProject(t, pool, projectSvc, localMeta(srv.URL, 50, 4))
	transitionState(t, projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
	seedApprovedCandidate(t, pool, pid, "c-1", "bola", "GET /ok", srv.URL,
		[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: srv.URL + "/ok"}}, nil, false, true)

	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/projects/"+pid.String()+"/verify", nil)
	req.Header.Set("Authorization", "Bearer "+testOpToken)
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /verify = %d %s", rec.Code, rec.Body.String())
	}

	deadline := time.Now().Add(10 * time.Second)
	var p *project.Project
	for time.Now().Before(deadline) {
		p, _ = projectSvc.Get(context.Background(), pid)
		if p.State == project.StateFailed {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if p == nil || p.State != project.StateFailed {
		t.Fatalf("expected project failed, got %+v", p)
	}
	if hits.Load() != 0 {
		t.Fatalf("target received %d requests despite audit failure, want 0", hits.Load())
	}
	if p.Failure == nil || p.Failure.Code != verify.FailureAuditUnavailable {
		t.Fatalf("failure = %+v, want code %s", p.Failure, verify.FailureAuditUnavailable)
	}
}

func TestVerifyJob_CompletesToReporting(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	chk := &fakeCheck{
		class: model.VulnClass("bola"),
		verifyFn: func(ctx context.Context, c checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
			req, _ := checks.NewRequest(ctx, checks.PlannedRequest{
				AuthCtx: "anonymous",
				Method:  http.MethodGet,
				URL:     env.BaseURL.String() + "/" + c.ID,
			})
			resp, err := send.Do(ctx, req)
			if err != nil {
				return checks.VerdictInconclusive, checks.Evidence{}, err
			}
			_ = resp.Body.Close()
			return checks.VerdictNotVulnerable, checks.Evidence{Reasoning: "clean " + c.ID}, nil
		},
	}

	vh := newVerifyHarness(t, harnessOpts{checks: []checks.Check{chk}, startRunner: true})
	pid := seedProject(t, vh.pool, vh.projectSvc, localMeta(srv.URL, 50, 4))
	transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
	for _, id := range []string{"c-1", "c-2", "c-3"} {
		seedApprovedCandidate(t, vh.pool, pid, id, "bola", "GET /"+id, srv.URL,
			[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: srv.URL + "/" + id}}, nil, false, true)
	}

	_ = vh.startVerify(t, pid)
	vh.waitForState(t, pid, project.StateReporting)

	findings, err := vh.repo.ListFindings(context.Background(), pid, nil)
	if err != nil || len(findings) != 3 {
		t.Fatalf("findings = (%d, %v), want 3", len(findings), err)
	}
}

func TestVerifyJob_LLMDisabled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	// Create a real disabled llm.Gateway (WK_LLM_ENABLED=false).
	pool := newPool(t)
	env := newTestEnvelope(t)
	projectSvc := project.NewService(pool)
	usageRepo := llm.NewUsageRepo(pool)
	llmCfg, err := llm.LoadConfig(func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatalf("llm.LoadConfig: %v", err)
	}
	disabledGW, err := llm.New(llmCfg, llm.Deps{
		Projects: projectSvc.Repository(),
		Masker:   llm.NewAuditMasker(mask.New(nil)),
		Usage:    usageRepo,
	})
	if err != nil {
		t.Fatalf("llm.New disabled: %v", err)
	}
	_ = pool
	_ = env

	vh := newVerifyHarness(t, harnessOpts{
		checks:      []checks.Check{simpleCheck("bola", checks.VerdictInconclusive, "500 error", "/err")},
		llmGateway:  disabledGW,
		startRunner: true,
	})
	pid := seedProject(t, vh.pool, vh.projectSvc, localMeta(srv.URL, 50, 4))
	transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
	seedApprovedCandidate(t, vh.pool, pid, "c-1", "bola", "GET /err", srv.URL,
		[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: srv.URL + "/err"}}, nil, false, true)

	_ = vh.startVerify(t, pid)
	vh.waitForState(t, pid, project.StateReporting)

	var llmCount int
	if err := vh.pool.QueryRow(context.Background(), `
		SELECT COUNT(*) FROM llm_usage_records WHERE project_id = $1 AND stage = 'verifying'`, pid).Scan(&llmCount); err != nil {
		t.Fatalf("query llm_usage_records: %v", err)
	}
	if llmCount != 0 {
		t.Fatalf("expected 0 verifying llm_usage_records when LLM disabled, got %d", llmCount)
	}
}

func TestVerifyJob_PersistFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	vh := newVerifyHarness(t, harnessOpts{
		checks:       []checks.Check{simpleCheck("bola", checks.VerdictNotVulnerable, "ok", "/ok")},
		repoEnvelope: crypto.NewEnvelope(failingKeyProvider{}),
		startRunner:  true,
	})
	pid := seedProject(t, vh.pool, vh.projectSvc, localMeta(srv.URL, 50, 4))
	transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
	seedApprovedCandidate(t, vh.pool, pid, "c-1", "bola", "GET /ok", srv.URL,
		[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: srv.URL + "/ok"}}, nil, false, true)

	_ = vh.startVerify(t, pid)
	p := vh.waitForState(t, pid, project.StateFailed)
	if p.Failure == nil || p.Failure.Code != verify.FailurePersistFailed {
		t.Fatalf("failure = %+v, want code %s", p.Failure, verify.FailurePersistFailed)
	}
}

func TestVerifyJob_RespectsRateLimit(t *testing.T) {
	var (
		mu    sync.Mutex
		times []time.Time
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	reqs := make([]checks.PlannedRequest, 5)
	for i := range reqs {
		reqs[i] = checks.PlannedRequest{
			AuthCtx: "anonymous",
			Method:  http.MethodGet,
			URL:     fmt.Sprintf("%s/rl/%d", srv.URL, i),
		}
	}

	concurrentChk := &fakeCheck{
		class: model.VulnClass("bola"),
		verifyFn: func(ctx context.Context, _ checks.Candidate, _ *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
			var wg sync.WaitGroup
			for _, pr := range reqs {
				wg.Add(1)
				go func(p checks.PlannedRequest) {
					defer wg.Done()
					req, _ := checks.NewRequest(ctx, p)
					resp, err := send.Do(ctx, req)
					if err == nil {
						_ = resp.Body.Close()
					}
				}(pr)
			}
			wg.Wait()
			return checks.VerdictNotVulnerable, checks.Evidence{Reasoning: "rate test"}, nil
		},
	}

	vh := newVerifyHarness(t, harnessOpts{checks: []checks.Check{concurrentChk}, startRunner: true})
	pid := seedProject(t, vh.pool, vh.projectSvc, localMeta(srv.URL, 2, 5))
	transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
	seedApprovedCandidate(t, vh.pool, pid, "c-1", "bola", "GET /rl", srv.URL, reqs, nil, false, true)

	_ = vh.startVerify(t, pid)
	vh.waitForState(t, pid, project.StateReporting)

	mu.Lock()
	defer mu.Unlock()
	if len(times) != 5 {
		t.Fatalf("received %d requests, want 5", len(times))
	}
	span := times[len(times)-1].Sub(times[0])
	if span < 1900*time.Millisecond {
		t.Fatalf("5 requests at rate_limit_rps=2 spanned only %s, want >= 1.9s", span)
	}
}

func TestMeasure_ExcludesRateWait(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	reqs := make([]checks.PlannedRequest, 3)
	for i := range reqs {
		reqs[i] = checks.PlannedRequest{
			AuthCtx: "anonymous",
			Method:  http.MethodGet,
			URL:     fmt.Sprintf("%s/m/%d", srv.URL, i),
		}
	}

	var (
		mu           sync.Mutex
		measurements []oracle.Measurement
	)
	measureChk := &fakeCheck{
		class: model.VulnClass("sqli"),
		verifyFn: func(ctx context.Context, _ checks.Candidate, _ *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
			for _, pr := range reqs {
				req, _ := checks.NewRequest(ctx, pr)
				resp, m, err := oracle.Measure(ctx, send, req)
				if err != nil {
					return checks.VerdictInconclusive, checks.Evidence{}, err
				}
				_ = resp.Body.Close()
				mu.Lock()
				measurements = append(measurements, m)
				mu.Unlock()
			}
			return checks.VerdictNotVulnerable, checks.Evidence{Reasoning: "measured"}, nil
		},
	}

	vh := newVerifyHarness(t, harnessOpts{checks: []checks.Check{measureChk}, startRunner: true})
	// rate_limit_rps = 0.5 -> ~2s wait between requests!
	pid := seedProject(t, vh.pool, vh.projectSvc, localMeta(srv.URL, 0.5, 1))
	transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
	seedApprovedCandidate(t, vh.pool, pid, "c-1", "sqli", "GET /m", srv.URL, reqs, nil, false, true)

	_ = vh.startVerify(t, pid)
	vh.waitForState(t, pid, project.StateReporting)

	mu.Lock()
	defer mu.Unlock()
	if len(measurements) != 3 {
		t.Fatalf("measurements = %d, want 3", len(measurements))
	}
	for i, m := range measurements {
		if !m.OK {
			t.Fatalf("measurement[%d].OK = false, want true", i)
		}
		if m.Duration >= time.Second {
			t.Fatalf("measurement[%d].Duration = %s, want < 1s (must exclude ~2s rate-limit wait)", i, m.Duration)
		}
	}
}
