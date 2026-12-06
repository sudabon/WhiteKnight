package report

import (
	"bytes"
	"context"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/llm/llmtest"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/project"
)

type stubCheck struct {
	class model.VulnClass
}

func (s stubCheck) Class() model.VulnClass { return s.class }
func (s stubCheck) Destructive() bool      { return false }
func (s stubCheck) Propose(context.Context, *model.CanonicalModel) ([]checks.Candidate, error) {
	return nil, nil
}
func (s stubCheck) Plan(context.Context, checks.Candidate, *checks.TargetEnv) ([]checks.PlannedRequest, error) {
	return nil, nil
}
func (s stubCheck) Verify(context.Context, checks.Candidate, *checks.TargetEnv, checks.Sender) (checks.Verdict, checks.Evidence, error) {
	return checks.VerdictInconclusive, checks.Evidence{}, nil
}

func TestRemediationTemplates(t *testing.T) {
	t.Parallel()

	bola := RemediationTemplateFor(string(model.ClassBOLA))
	if !hasReferenceID(bola.References, "CWE-639") {
		t.Errorf("bola references = %+v, want CWE-639", bola.References)
	}
	if !hasReferenceID(bola.References, "OWASP API Security Top 10 2023 API1") {
		t.Errorf("bola references = %+v, want OWASP API1:2023", bola.References)
	}

	sqli := RemediationTemplateFor(string(model.ClassInjection))
	if !hasReferenceID(sqli.References, "CWE-89") {
		t.Errorf("sqli references = %+v, want CWE-89", sqli.References)
	}

	unknown := RemediationTemplateFor("custom_class")
	if !strings.Contains(unknown.Summary, "未定義") {
		t.Errorf("unknown summary = %q, want mention of undefined class template", unknown.Summary)
	}
	if len(unknown.Actions) == 0 {
		t.Errorf("unknown actions empty, want generic guidance")
	}
}

func TestRemediationStartupCheck(t *testing.T) {
	t.Parallel()

	reg, err := checks.NewRegistry(
		stubCheck{class: model.ClassBOLA},
		stubCheck{class: model.ClassInjection},
		stubCheck{class: model.VulnClass("ssrf_custom")},
	)
	if err != nil {
		t.Fatalf("NewRegistry() error = %v", err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	missing := CheckRemediationTemplates(reg, logger)

	if len(missing) != 1 || missing[0] != "ssrf_custom" {
		t.Fatalf("missing = %v, want [ssrf_custom]", missing)
	}
	if got := strings.Count(logBuf.String(), "level=WARN"); got != 1 {
		t.Errorf("warn log count = %d, want 1; log:\n%s", got, logBuf.String())
	}
}

type fakeProjectSource struct {
	id uuid.UUID
}

func (f fakeProjectSource) Get(_ context.Context, id uuid.UUID) (*project.Project, error) {
	if id != f.id {
		return nil, project.ErrNotFound
	}
	return &project.Project{ID: id, Name: "test"}, nil
}

type memUsageRecorder struct {
	mu      sync.Mutex
	records []llm.UsageRecord
}

func (m *memUsageRecorder) Insert(_ context.Context, rec llm.UsageRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records = append(m.records, rec)
	return nil
}

func (m *memUsageRecorder) Records() []llm.UsageRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]llm.UsageRecord(nil), m.records...)
}

func newTestLLMGateway(t *testing.T, srv *llmtest.Server, projectID uuid.UUID, timeout time.Duration, usage *memUsageRecorder) llm.Gateway {
	t.Helper()
	baseURL, err := url.Parse(srv.BaseURL())
	if err != nil {
		t.Fatalf("parse base url: %v", err)
	}
	cfg := llm.DefaultConfig()
	cfg.Enabled = true
	cfg.BaseURL = baseURL
	cfg.Model = "test-model"
	cfg.APIKey = llm.NewAPIKey("test-api-key")
	cfg.Timeout = timeout
	gw, err := llm.New(cfg, llm.Deps{
		Projects: fakeProjectSource{id: projectID},
		Masker:   llm.NewAuditMasker(mask.New(mask.NoSecrets{})),
		Usage:    usage,
	})
	if err != nil {
		t.Fatalf("llm.New() error = %v", err)
	}
	return gw
}

func makeTwoSampleFindings(responseMarker string) []Finding {
	return []Finding{
		{
			CandidateID: "bola-1",
			Verdict:     VerdictVulnerable,
			Class:       string(model.ClassBOLA),
			ClassName:   ClassDisplayName(string(model.ClassBOLA)),
			Endpoint:    Endpoint{ID: "GET /orders/{id}", Method: "GET", Path: "/orders/{id}"},
			Source:      &SourceLocation{File: "handler.go", Line: 42},
			Handler:     &SourceLocation{File: "handler.go", Line: 40},
			Rationale:   "missing owner check",
			Reasoning:   "userB read userA order with " + responseMarker,
			Evidence: Evidence{
				Available: true,
				Exchanges: []Exchange{
					{
						Seq:         1,
						AuthContext: "userB",
						Response: &HTTPResponse{
							Status: 200,
							Body:   &Body{Encoding: BodyEncodingUTF8, Content: responseMarker},
						},
					},
				},
			},
			Remediation: Remediation{Template: RemediationTemplateFor(string(model.ClassBOLA))},
		},
		{
			CandidateID: "sqli-1",
			Verdict:     VerdictVulnerable,
			Class:       string(model.ClassInjection),
			ClassName:   ClassDisplayName(string(model.ClassInjection)),
			Endpoint:    Endpoint{ID: "GET /items", Method: "GET", Path: "/items"},
			Source:      &SourceLocation{File: "repo.go", Line: 18},
			Rationale:   "string concatenation in SQL",
			Reasoning:   "boolean-based diff " + responseMarker,
			Evidence: Evidence{
				Available: true,
				Exchanges: []Exchange{
					{
						Seq:         1,
						AuthContext: "anonymous",
						Response: &HTTPResponse{
							Status: 200,
							Body:   &Body{Encoding: BodyEncodingUTF8, Content: responseMarker},
						},
					},
				},
			},
			Remediation: Remediation{Template: RemediationTemplateFor(string(model.ClassInjection))},
		},
	}
}

func TestRemediationLLM(t *testing.T) {
	t.Parallel()

	projectID := uuid.New()
	repCfg := config.Report{
		MaxBodyBytes:       16 << 10,
		LLMBudget:          10 * time.Second,
		LLMMaxOutputTokens: 800,
	}

	t.Run("disabled_gateway_makes_no_calls", func(t *testing.T) {
		t.Parallel()
		findings := makeTwoSampleFindings("MARKER-DISABLED")
		EnrichRemediation(t.Context(), llm.Disabled(), projectID, findings, nil, repCfg)
		for i, f := range findings {
			if f.Remediation.LLM.Status != LLMStatusDisabled {
				t.Errorf("findings[%d].Status = %q, want %q", i, f.Remediation.LLM.Status, LLMStatusDisabled)
			}
			if f.Remediation.LLM.Text != nil {
				t.Errorf("findings[%d].Text = %v, want nil", i, f.Remediation.LLM.Text)
			}
		}
	})

	t.Run("enabled_meters_reporting_and_omits_response_data", func(t *testing.T) {
		t.Parallel()
		srv := llmtest.NewServer()
		t.Cleanup(srv.Close)
		sc := llmtest.DefaultScenario()
		sc.Content = "修正例: 所有者確認と tok-userA-001 の除去\x00\x07\n" + strings.Repeat("あ", 4100)
		srv.SetScenario(sc)

		usage := &memUsageRecorder{}
		gw := newTestLLMGateway(t, srv, projectID, 5*time.Second, usage)
		masker, err := NewEvidenceMasker(t.Context(), projectID, staticSecretSource{secrets: []string{"tok-userA-001"}})
		if err != nil {
			t.Fatal(err)
		}

		marker := "UNIQUE-RESPONSE-MARKER-99999"
		findings := makeTwoSampleFindings(marker)
		EnrichRemediation(t.Context(), gw, projectID, findings, masker, repCfg)

		if srv.RequestCount() != 2 {
			t.Fatalf("LLM request count = %d, want 2", srv.RequestCount())
		}
		for i, req := range srv.Requests() {
			if strings.Contains(string(req.Body), marker) {
				t.Errorf("LLM request[%d] leaked response marker", i)
			}
		}
		recs := usage.Records()
		if len(recs) != 2 {
			t.Fatalf("usage records = %d, want 2", len(recs))
		}
		for i, r := range recs {
			if r.Stage != llm.StageReporting {
				t.Errorf("usage[%d].Stage = %q, want %q", i, r.Stage, llm.StageReporting)
			}
			if r.Purpose != PurposeRemediation {
				t.Errorf("usage[%d].Purpose = %q, want %q", i, r.Purpose, PurposeRemediation)
			}
		}
		for i, f := range findings {
			if f.Remediation.LLM.Status != LLMStatusGenerated {
				t.Errorf("findings[%d].Status = %q, want %q", i, f.Remediation.LLM.Status, LLMStatusGenerated)
			}
			if f.Remediation.LLM.Text == nil {
				t.Fatalf("findings[%d].Text is nil", i)
			}
			txt := *f.Remediation.LLM.Text
			if strings.Contains(txt, "tok-userA-001") {
				t.Errorf("findings[%d].Text leaked secret", i)
			}
			if strings.ContainsAny(txt, "\x00\x07") {
				t.Errorf("findings[%d].Text contains control characters", i)
			}
			if len([]rune(txt)) > maxLLMRemediationRunes {
				t.Errorf("findings[%d].Text rune len = %d, exceeds %d", i, len([]rune(txt)), maxLLMRemediationRunes)
			}
			if f.Remediation.LLM.Disclaimer == nil || !strings.Contains(*f.Remediation.LLM.Disclaimer, "LLM") {
				t.Errorf("findings[%d].Disclaimer = %v, want LLM notice", i, f.Remediation.LLM.Disclaimer)
			}
		}
	})

	t.Run("timeout_marks_failed_and_keeps_template", func(t *testing.T) {
		t.Parallel()
		srv := llmtest.NewServer()
		t.Cleanup(srv.Close)
		sc := llmtest.DefaultScenario()
		sc.Delay = 300 * time.Millisecond
		srv.SetScenario(sc)

		usage := &memUsageRecorder{}
		gw := newTestLLMGateway(t, srv, projectID, 50*time.Millisecond, usage)
		findings := makeTwoSampleFindings("MARKER-TIMEOUT")
		EnrichRemediation(t.Context(), gw, projectID, findings, nil, repCfg)

		for i, f := range findings {
			if f.Remediation.LLM.Status != LLMStatusFailed {
				t.Errorf("findings[%d].Status = %q, want %q", i, f.Remediation.LLM.Status, LLMStatusFailed)
			}
			if f.Remediation.Template.Title == "" {
				t.Errorf("findings[%d].Template was lost on failure", i)
			}
		}
	})

	t.Run("budget_exceeded_marks_remaining_skipped", func(t *testing.T) {
		t.Parallel()
		srv := llmtest.NewServer()
		t.Cleanup(srv.Close)
		sc := llmtest.DefaultScenario()
		sc.Delay = 2 * time.Second
		srv.SetScenario(sc)

		usage := &memUsageRecorder{}
		gw := newTestLLMGateway(t, srv, projectID, 5*time.Second, usage)
		shortCfg := config.Report{
			MaxBodyBytes:       16 << 10,
			LLMBudget:          1 * time.Second,
			LLMMaxOutputTokens: 800,
		}
		findings := makeTwoSampleFindings("MARKER-BUDGET")
		EnrichRemediation(t.Context(), gw, projectID, findings, nil, shortCfg)

		if findings[0].Remediation.LLM.Status != LLMStatusFailed {
			t.Errorf("findings[0].Status = %q, want %q", findings[0].Remediation.LLM.Status, LLMStatusFailed)
		}
		if findings[1].Remediation.LLM.Status != LLMStatusSkipped {
			t.Errorf("findings[1].Status = %q, want %q", findings[1].Remediation.LLM.Status, LLMStatusSkipped)
		}
		if srv.RequestCount() != 1 {
			t.Errorf("LLM request count = %d, want 1", srv.RequestCount())
		}
	})
}

func hasReferenceID(refs []Reference, id string) bool {
	for _, r := range refs {
		if r.ID == id {
			return true
		}
	}
	return false
}
