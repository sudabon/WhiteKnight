package verify_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/llm/llmtest"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/verify"
)

func newTestLLMGateway(t *testing.T, vh *verifyHarness, baseURL string, timeoutSeconds string) llm.Gateway {
	t.Helper()
	env := map[string]string{
		"WK_LLM_ENABLED":         "true",
		"WK_LLM_BASE_URL":        baseURL,
		"WK_LLM_API_KEY":         "fake-api-key-12345678",
		"WK_LLM_MODEL":           "fake-llm-1",
		"WK_LLM_TIMEOUT_SECONDS": timeoutSeconds,
	}
	cfg, err := llm.LoadConfig(func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	})
	if err != nil {
		t.Fatalf("llm.LoadConfig: %v", err)
	}
	gw, err := llm.New(cfg, llm.Deps{
		Projects: vh.projectSvc.Repository(),
		Masker:   llm.NewAuditMasker(vh.masker),
		Usage:    vh.usageRepo,
	})
	if err != nil {
		t.Fatalf("llm.New: %v", err)
	}
	return gw
}

func TestAnnotate(t *testing.T) {
	t.Run("inconclusive_note_does_not_promote_verdict_and_masks_secrets", func(t *testing.T) {
		secretVal := "SUPER_SECRET_TOKEN_XYZ_999"
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"debug":"leaked ` + secretVal + `"}`))
		}))
		defer target.Close()

		fakeLLM := llmtest.NewServer()
		defer fakeLLM.Close()
		longAdvice := "この応答は脆弱性を示している。" + strings.Repeat("詳細確認。", 600)
		fakeLLM.SetScenario(llmtest.Scenario{
			Content: longAdvice,
			Model:   "fake-llm-1",
			Usage:   &llmtest.Usage{PromptTokens: 40, CompletionTokens: 20},
		})

		vh := newVerifyHarness(t, harnessOpts{
			checks:      []checks.Check{simpleCheck("bola", checks.VerdictInconclusive, "error with "+secretVal, "/err")},
			startRunner: false,
		})
		gw := newTestLLMGateway(t, vh, fakeLLM.BaseURL(), "5")

		// Re-register verify job with the live fake LLM gateway.
		reg, _ := checks.NewRegistry(simpleCheck("bola", checks.VerdictInconclusive, "error with "+secretVal, "/err"))
		vJob := verify.NewJob(verify.JobDeps{
			Pool:         vh.pool,
			Projects:     vh.projectSvc,
			StaticRepo:   vh.staticRepo,
			AuthContexts: vh.authSvc,
			Gate:         vh.gate,
			Recorder:     vh.recorder,
			Registry:     reg,
			Repo:         vh.repo,
			LLM:          gw,
			Masker:       vh.masker,
		})
		vh.runner.Register(verify.JobKindVerify, vJob.HandleJob)
		runCtx, cancel := context.WithCancel(context.Background())
		vh.runner.Start(runCtx)
		t.Cleanup(func() {
			cancel()
			_ = vh.runner.Shutdown(5 * time.Second)
		})

		pid := seedProject(t, vh.pool, vh.projectSvc, localMeta(target.URL, 50, 4))
		if _, err := vh.authSvc.Register(context.Background(), pid, "op-1", authctx.RegisterInput{
			Name:   "userB",
			Kind:   authctx.KindBearer,
			Secret: authctx.NewSecretString(secretVal),
		}); err != nil {
			t.Fatalf("register secret: %v", err)
		}
		transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
		seedApprovedCandidate(t, vh.pool, pid, "c-1", "bola", "GET /err", target.URL,
			[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: target.URL + "/err"}}, nil, false, true)

		_ = vh.startVerify(t, pid)
		vh.waitForState(t, pid, project.StateReporting)

		findings, err := vh.repo.ListFindings(context.Background(), pid, nil)
		if err != nil || len(findings) != 1 {
			t.Fatalf("findings = (%d, %v), want 1", len(findings), err)
		}
		f := findings[0]
		if f.Verdict != "inconclusive" {
			t.Fatalf("verdict = %q, must remain inconclusive even when LLM claims vulnerable", f.Verdict)
		}
		if f.LLMNote == nil || f.LLMNote.Origin != "llm" || f.LLMNote.Model != "fake-llm-1" {
			t.Fatalf("unexpected llm_note: %+v", f.LLMNote)
		}
		if utf8.RuneCountInString(f.LLMNote.Text) != verify.MaxLLMNoteRunes {
			t.Fatalf("llm_note rune length = %d, want truncated to %d", utf8.RuneCountInString(f.LLMNote.Text), verify.MaxLLMNoteRunes)
		}

		// Verify 1 LLM usage record for stage=verifying.
		var usageCount int
		if err := vh.pool.QueryRow(context.Background(), `
			SELECT COUNT(*) FROM llm_usage_records WHERE project_id = $1 AND stage = 'verifying'`, pid).Scan(&usageCount); err != nil {
			t.Fatalf("query llm_usage_records: %v", err)
		}
		if usageCount != 1 {
			t.Fatalf("llm_usage_records count = %d, want 1", usageCount)
		}

		// Verify prompt received by fake LLM server never contains registered secret!
		reqs := fakeLLM.Requests()
		if len(reqs) != 1 {
			t.Fatalf("fake LLM requests = %d, want 1", len(reqs))
		}
		if strings.Contains(string(reqs[0].Body), secretVal) {
			t.Fatalf("registered secret leaked into LLM prompt: %s", string(reqs[0].Body))
		}
	})

	t.Run("timeout_leaves_llm_note_nil_and_completes_to_reporting", func(t *testing.T) {
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer target.Close()

		fakeLLM := llmtest.NewServer()
		defer fakeLLM.Close()
		fakeLLM.SetScenario(llmtest.Scenario{
			Content: "too slow",
			Delay:   3 * time.Second,
		})

		vh := newVerifyHarness(t, harnessOpts{startRunner: false})
		gw := newTestLLMGateway(t, vh, fakeLLM.BaseURL(), "1")
		reg, _ := checks.NewRegistry(simpleCheck("bola", checks.VerdictInconclusive, "500 error", "/err"))
		vJob := verify.NewJob(verify.JobDeps{
			Pool:         vh.pool,
			Projects:     vh.projectSvc,
			StaticRepo:   vh.staticRepo,
			AuthContexts: vh.authSvc,
			Gate:         vh.gate,
			Recorder:     vh.recorder,
			Registry:     reg,
			Repo:         vh.repo,
			LLM:          gw,
			Masker:       vh.masker,
		})
		vh.runner.Register(verify.JobKindVerify, vJob.HandleJob)
		runCtx, cancel := context.WithCancel(context.Background())
		vh.runner.Start(runCtx)
		t.Cleanup(func() {
			cancel()
			_ = vh.runner.Shutdown(5 * time.Second)
		})

		pid := seedProject(t, vh.pool, vh.projectSvc, localMeta(target.URL, 50, 4))
		transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
		seedApprovedCandidate(t, vh.pool, pid, "c-1", "bola", "GET /err", target.URL,
			[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: target.URL + "/err"}}, nil, false, true)

		_ = vh.startVerify(t, pid)
		vh.waitForState(t, pid, project.StateReporting)

		findings, err := vh.repo.ListFindings(context.Background(), pid, nil)
		if err != nil || len(findings) != 1 {
			t.Fatalf("findings = (%d, %v), want 1", len(findings), err)
		}
		if findings[0].LLMNote != nil {
			t.Fatalf("expected llm_note=nil on timeout, got %+v", findings[0].LLMNote)
		}
	})

	t.Run("definitive_verdicts_never_call_llm", func(t *testing.T) {
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer target.Close()

		fakeLLM := llmtest.NewServer()
		defer fakeLLM.Close()

		vh := newVerifyHarness(t, harnessOpts{startRunner: false})
		gw := newTestLLMGateway(t, vh, fakeLLM.BaseURL(), "5")
		reg, _ := checks.NewRegistry(
			simpleCheck("bola", checks.VerdictVulnerable, "confirmed bola", "/v"),
			simpleCheck("sqli", checks.VerdictNotVulnerable, "safe sqli", "/nv"),
		)
		vJob := verify.NewJob(verify.JobDeps{
			Pool:         vh.pool,
			Projects:     vh.projectSvc,
			StaticRepo:   vh.staticRepo,
			AuthContexts: vh.authSvc,
			Gate:         vh.gate,
			Recorder:     vh.recorder,
			Registry:     reg,
			Repo:         vh.repo,
			LLM:          gw,
			Masker:       vh.masker,
		})
		vh.runner.Register(verify.JobKindVerify, vJob.HandleJob)
		runCtx, cancel := context.WithCancel(context.Background())
		vh.runner.Start(runCtx)
		t.Cleanup(func() {
			cancel()
			_ = vh.runner.Shutdown(5 * time.Second)
		})

		pid := seedProject(t, vh.pool, vh.projectSvc, localMeta(target.URL, 50, 4))
		transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)
		seedApprovedCandidate(t, vh.pool, pid, "c-1", "bola", "GET /v", target.URL,
			[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: target.URL + "/v"}}, nil, false, true)
		seedApprovedCandidate(t, vh.pool, pid, "c-2", "sqli", "GET /nv", target.URL,
			[]checks.PlannedRequest{{AuthCtx: "anonymous", Method: "GET", URL: target.URL + "/nv"}}, nil, false, true)

		_ = vh.startVerify(t, pid)
		vh.waitForState(t, pid, project.StateReporting)

		if fakeLLM.RequestCount() != 0 {
			t.Fatalf("expected 0 LLM calls for vulnerable/not_vulnerable, got %d", fakeLLM.RequestCount())
		}
		var usageCount int
		_ = vh.pool.QueryRow(context.Background(), `
			SELECT COUNT(*) FROM llm_usage_records WHERE project_id = $1 AND stage = 'verifying'`, pid).Scan(&usageCount)
		if usageCount != 0 {
			t.Fatalf("expected 0 verifying llm_usage_records, got %d", usageCount)
		}
	})
}
