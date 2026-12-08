package report

import (
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/labstack/echo/v4"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/auth"
	"github.com/sudabon/whiteknight/internal/blob"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/llm/llmtest"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/server"
)

func TestIntegrationReportFlow(t *testing.T) {
	pool, _ := startDBSuite(t)
	blobs, err := blob.NewLocalFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blobs.Close() })

	env := newTestEnvelope(t)
	secretVal := "tok-integration-userA-secret-98765"
	secretSrc := staticSecretSource{secrets: []string{secretVal}}
	masker := mask.New(secretSrc)
	auditStore := audit.NewStore(env)
	recorder := audit.NewRecorder(auditStore, masker)
	projSvc := project.NewService(pool, project.WithTransitionHooks(audit.NewTransitionHook(recorder)))

	proj := seedProjectInState(t, pool, projSvc, project.StateReporting)

	// Start fake LLM server backed by real UsageRepo on PostgreSQL.
	llmSrv := llmtest.NewServer()
	t.Cleanup(llmSrv.Close)
	sc := llmtest.DefaultScenario()
	sc.Content = "ハンドラで所有者 ID と要求主体 ID の一致を検証してください。"
	llmSrv.SetScenario(sc)

	baseURL, err := url.Parse(llmSrv.BaseURL())
	if err != nil {
		t.Fatal(err)
	}
	llmCfg := llm.DefaultConfig()
	llmCfg.Enabled = true
	llmCfg.BaseURL = baseURL
	llmCfg.Model = "fake-model"
	llmCfg.APIKey = llm.NewAPIKey("fake-key")
	llmCfg.Timeout = 5 * time.Second

	usageRepo := llm.NewUsageRepo(pool)
	gw, err := llm.New(llmCfg, llm.Deps{
		Projects: projSvc.Repository(),
		Masker:   llm.NewAuditMasker(masker),
		Usage:    usageRepo,
	})
	if err != nil {
		t.Fatalf("llm.New: %v", err)
	}

	p0 := 0
	auditID := "11111111-2222-4333-8444-555555555555"
	collector := NewCollector(CollectorDeps{
		EngineVersion: "0.1.0",
		Findings: fakeFindingsSource{
			items: []FindingInput{
				{
					CandidateID:       "bola-order-1",
					Class:             "bola",
					EndpointID:        "GET /orders/{id}",
					Source:            &SourceLocation{File: "handler.go", Line: 42},
					TentativeSeverity: "high",
					Verdict:           VerdictVulnerable,
					Reasoning:         "userB read userA order leaking " + secretVal,
					EvidenceAvailable: true,
					Exchanges: []ExchangeInput{
						{
							Seq:          1,
							PlanIndex:    &p0,
							AuthContext:  "userA",
							AuditEventID: &auditID,
							StartedAt:    project.Timestamp(time.Date(2026, 12, 4, 8, 20, 0, 0, time.UTC)),
							DurationMS:   15,
							Request: &RawHTTPRequest{
								Method: "GET",
								URL:    "https://api.example.com/orders/2?ref=" + secretVal,
							},
							Response: &RawHTTPResponse{
								Status: 200,
								Body:   []byte(`{"id":2,"token":"` + secretVal + `"}`),
							},
						},
					},
				},
			},
		},
		Investigation: fakeInvestigationSource{
			inv: &InvestigationInput{
				Endpoints: []EndpointInput{
					{ID: "GET /orders/{id}", Method: "GET", Path: "/orders/{id}", Handler: &SourceLocation{File: "handler.go", Line: 40}},
					{ID: "GET /reports", Method: "GET", Path: "/reports"},
				},
				Candidates: []CandidateInput{
					{ID: "bola-order-1", Class: "bola", EndpointID: "GET /orders/{id}", Source: &SourceLocation{File: "handler.go", Line: 42}, Rationale: "no owner check", TentativeSeverity: "high"},
					{ID: "bola-unapproved", Class: "bola", EndpointID: "GET /reports"},
				},
				Warnings: []WarningInput{
					{Code: "endpoint_without_handler", Message: "missing handler", EndpointID: "GET /reports"},
				},
			},
		},
		Statuses: fakeStatusSource{
			items: map[string]CandidateStatusInput{
				"bola-order-1":    {CandidateID: "bola-order-1", Approved: true, Approvable: true, PlanNotes: []string{"access order #2"}},
				"bola-unapproved": {CandidateID: "bola-unapproved", Approved: false, Approvable: true},
			},
		},
		AuthContexts: fakeAuthInfoSource{
			items: []AuthContextInfoInput{
				{Name: "userA", Kind: "bearer", Headers: []string{"Authorization"}},
			},
		},
		Secrets: secretSrc,
	})

	store := NewStore(pool, blobs, env)
	svc := NewService(ServiceDeps{
		Pool:      pool,
		Projects:  projSvc,
		Collector: collector,
		Store:     store,
		LLM:       gw,
		Config:    config.Report{MaxBodyBytes: 16 << 10, LLMBudget: 10 * time.Second, LLMMaxOutputTokens: 800},
	})
	handler := NewHandler(svc)

	tokenHash := sha256.Sum256([]byte(testAPIToken))
	authenticator, err := auth.NewAuthenticator([]config.Operator{{ID: "alice", TokenSHA256: tokenHash}})
	if err != nil {
		t.Fatal(err)
	}
	e := server.New(server.Deps{
		Logger:         server.NewLogger(io.Discard, 0),
		Auth:           authenticator,
		DB:             pool,
		RegisterRoutes: []func(*echo.Group){handler.RegisterRoutes},
	})

	// 1. POST /report -> 201, state transitions to done.
	post1 := doAuthRequest(t, e, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/report", "")
	if post1.Code != http.StatusCreated {
		t.Fatalf("POST #1 = %d: %s", post1.Code, post1.Body.String())
	}
	var res1 GenerateResult
	if err := json.Unmarshal(post1.Body.Bytes(), &res1); err != nil {
		t.Fatal(err)
	}
	if res1.State != project.StateDone || res1.Generation != 1 {
		t.Fatalf("res1 = %+v", res1)
	}

	// 2. GET all 3 formats: secret must never appear; JSON must conform to v1.0 schema.
	sch := compileReportV1Schema(t)
	for _, f := range AllFormats() {
		rec := doAuthRequest(t, e, http.MethodGet, "/api/v1/projects/"+proj.ID.String()+"/report/"+string(f), "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", f, rec.Code, rec.Body.String())
		}
		bodyStr := rec.Body.String()
		if strings.Contains(bodyStr, secretVal) {
			t.Errorf("%s leaked registered secret value", f)
		}
		if !strings.Contains(bodyStr, "****") {
			t.Errorf("%s expected masked replacement ****", f)
		}
		if f == FormatJSON {
			var parsed any
			if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
				t.Fatal(err)
			}
			if err := sch.Validate(parsed); err != nil {
				t.Errorf("JSON failed schema validation: %v", err)
			}
		}
	}

	countReportingUsage := func() int {
		var n int
		if err := pool.QueryRow(t.Context(), `
			SELECT COUNT(*) FROM llm_usage_records
			WHERE project_id = $1 AND stage = 'reporting' AND purpose = 'report.remediation'`, proj.ID,
		).Scan(&n); err != nil {
			t.Fatalf("query llm_usage_records: %v", err)
		}
		return n
	}
	usageAfterFirst := countReportingUsage()
	if usageAfterFirst != 1 {
		t.Fatalf("reporting usage after first generation = %d, want 1", usageAfterFirst)
	}

	// 3. Regenerate in done -> generation 2 and reporting usage increases.
	post2 := doAuthRequest(t, e, http.MethodPost, "/api/v1/projects/"+proj.ID.String()+"/report", `{"formats":["json"]}`)
	if post2.Code != http.StatusCreated {
		t.Fatalf("POST #2 = %d: %s", post2.Code, post2.Body.String())
	}
	usageAfterSecond := countReportingUsage()
	if usageAfterSecond != usageAfterFirst+1 {
		t.Errorf("reporting usage after regeneration = %d, want %d", usageAfterSecond, usageAfterFirst+1)
	}
}

func TestIntegrationNoActiveSend(t *testing.T) {
	pool, _ := startDBSuite(t)
	blobs, err := blob.NewLocalFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blobs.Close() })

	// Local HTTP server representing the diagnosis target: MUST receive 0 requests during report generation.
	var targetHits atomic.Int64
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(targetSrv.Close)
	targetURL, err := url.Parse(targetSrv.URL)
	if err != nil {
		t.Fatal(err)
	}

	env := newTestEnvelope(t)
	masker := mask.New(mask.NoSecrets{})
	auditStore := audit.NewStore(env)
	recorder := audit.NewRecorder(auditStore, masker)
	projSvc := project.NewService(pool, project.WithTransitionHooks(audit.NewTransitionHook(recorder)))

	proj := seedProjectInState(t, pool, projSvc, project.StateReporting)

	collector := NewCollector(CollectorDeps{
		EngineVersion: "0.1.0",
		Findings: fakeFindingsSource{
			items: []FindingInput{
				{
					CandidateID:       "sqli-target-1",
					Class:             "injection_sqli",
					EndpointID:        "GET /items",
					Source:            &SourceLocation{File: "items.go", Line: 20},
					Verdict:           VerdictVulnerable,
					Reasoning:         "recorded during verification",
					EvidenceAvailable: true,
					Exchanges: []ExchangeInput{
						{
							Seq:         1,
							AuthContext: "anonymous",
							StartedAt:   project.Timestamp(time.Date(2026, 12, 4, 8, 20, 0, 0, time.UTC)),
							DurationMS:  10,
							Request:     &RawHTTPRequest{Method: "GET", URL: targetURL.String() + "/items?q=1"},
							Response:    &RawHTTPResponse{Status: 200, Body: []byte(`[]`)},
						},
					},
				},
			},
		},
		Secrets: mask.NoSecrets{},
	})

	svc := NewService(ServiceDeps{
		Pool:      pool,
		Projects:  projSvc,
		Collector: collector,
		Store:     NewStore(pool, blobs, env),
		LLM:       llm.Disabled(),
		Config:    config.Report{MaxBodyBytes: 16 << 10, LLMBudget: 10 * time.Second, LLMMaxOutputTokens: 800},
	})

	countActiveAuditEvents := func() int {
		var n int
		if qErr := pool.QueryRow(t.Context(), `
			SELECT COUNT(*) FROM audit_events
			WHERE project_id = $1 AND type IN ('http_exchange', 'scope_decision')`, proj.ID,
		).Scan(&n); qErr != nil {
			t.Fatalf("query active audit events: %v", qErr)
		}
		return n
	}

	beforeAudit := countActiveAuditEvents()

	res, err := svc.Generate(t.Context(), proj.ID, "alice", nil)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if res.State != project.StateDone {
		t.Fatalf("state = %s, want done", res.State)
	}

	if hits := targetHits.Load(); hits != 0 {
		t.Errorf("diagnosis target received %d active HTTP requests during report generation, want 0", hits)
	}
	afterAudit := countActiveAuditEvents()
	if afterAudit != beforeAudit {
		t.Errorf("http_exchange/scope_decision audit events grew from %d to %d during report generation", beforeAudit, afterAudit)
	}
}
