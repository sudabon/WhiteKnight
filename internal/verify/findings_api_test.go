package verify_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/verify"
)

func TestFindingsAPI(t *testing.T) {
	ctx := context.Background()
	vh := newVerifyHarness(t, harnessOpts{startRunner: false})

	getFindings := func(projectID, query, token string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		path := "/api/v1/projects/" + projectID + "/findings"
		if query != "" {
			path += "?" + query
		}
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		vh.echo.ServeHTTP(rec, req)
		return rec
	}

	// Seed a project in reporting state with 1 vulnerable, 1 not_vulnerable, 1 inconclusive.
	pid := seedProject(t, vh.pool, vh.projectSvc)
	seedCandidate(t, vh.pool, pid, "c-1", "bola", "GET /orders/1")
	seedCandidate(t, vh.pool, pid, "c-2", "sqli", "GET /search")
	seedCandidate(t, vh.pool, pid, "c-3", "bola", "GET /orders/3")
	transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval, project.StateVerifying)

	runID := uuid.New()
	now := time.Now().UTC()
	if err := db.WithTx(ctx, vh.pool, func(txCtx context.Context, tx pgx.Tx) error {
		return vh.repo.CreateRunTx(txCtx, tx, verify.Run{
			ID: runID, ProjectID: pid, StartedBy: "op-1", StartedAt: now,
		}, []verify.Item{
			{RunID: runID, CandidateID: "c-1", Ord: 0, Class: "bola", ApprovedPlanHash: "h1"},
			{RunID: runID, CandidateID: "c-2", Ord: 1, Class: "sqli", ApprovedPlanHash: "h2"},
			{RunID: runID, CandidateID: "c-3", Ord: 2, Class: "bola", ApprovedPlanHash: "h3"},
		})
	}); err != nil {
		t.Fatalf("CreateRunTx: %v", err)
	}

	// Save only 1 finding first -> test verifying progress-only response!
	if saved, err := vh.repo.SaveFinding(ctx, verify.FindingRecord{
		ID: uuid.New(), ProjectID: pid, RunID: runID, CandidateID: "c-1",
		Class: "bola", EndpointID: "GET /orders/1", SourceRef: verify.SourceRef{File: "a.go", Line: 10},
		TentativeSeverity: model.SeverityHigh, Destructive: false,
		Verdict: checks.VerdictVulnerable, Reasoning: "proven bola", PlanHash: "h1",
		StartedAt: now, FinishedAt: now.Add(time.Second),
	}); err != nil || !saved {
		t.Fatalf("SaveFinding c-1: %t %v", saved, err)
	}

	t.Run("verifying_returns_progress_only", func(t *testing.T) {
		rec := getFindings(pid.String(), "", testOpToken)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d body=%s, want 200", rec.Code, rec.Body.String())
		}
		var raw map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Fatal(err)
		}
		if raw["state"] != "verifying" {
			t.Fatalf("state = %v, want verifying", raw["state"])
		}
		prog, _ := raw["progress"].(map[string]any)
		if prog["total"] != float64(3) || prog["completed"] != float64(1) {
			t.Fatalf("progress = %v, want {total:3 completed:1}", prog)
		}
		if raw["summary"] != nil || raw["findings"] != nil {
			t.Fatalf("expected summary=null and findings=null in verifying, got summary=%v findings=%v", raw["summary"], raw["findings"])
		}
	})

	// Finish saving remaining 2 findings and transition to reporting.
	if saved, err := vh.repo.SaveFinding(ctx, verify.FindingRecord{
		ID: uuid.New(), ProjectID: pid, RunID: runID, CandidateID: "c-2",
		Class: "sqli", EndpointID: "GET /search", SourceRef: verify.SourceRef{File: "b.go", Line: 20},
		TentativeSeverity: model.SeverityMedium, Destructive: false,
		Verdict: checks.VerdictNotVulnerable, Reasoning: "safe", PlanHash: "h2",
		StartedAt: now, FinishedAt: now.Add(time.Second),
	}); err != nil || !saved {
		t.Fatalf("SaveFinding c-2: %t %v", saved, err)
	}
	reasonCode := verify.ReasonVerifyTimeout
	if saved, err := vh.repo.SaveFinding(ctx, verify.FindingRecord{
		ID: uuid.New(), ProjectID: pid, RunID: runID, CandidateID: "c-3",
		Class: "bola", EndpointID: "GET /orders/3", SourceRef: verify.SourceRef{File: "c.go", Line: 30},
		TentativeSeverity: model.SeverityLow, Destructive: true,
		Verdict: checks.VerdictInconclusive, ReasonCode: &reasonCode, Reasoning: "timed out",
		LLMNote:  &verify.LLMNote{Origin: "llm", Text: "check manually", Model: "m1"},
		PlanHash: "h3", StartedAt: now, FinishedAt: now.Add(time.Second),
	}); err != nil || !saved {
		t.Fatalf("SaveFinding c-3: %t %v", saved, err)
	}
	transitionState(t, vh.projectSvc, pid, project.StateReporting)

	t.Run("filter_by_verdict_keeps_full_summary", func(t *testing.T) {
		rec := getFindings(pid.String(), "verdict=vulnerable,inconclusive", testOpToken)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d body=%s, want 200", rec.Code, rec.Body.String())
		}
		var resp struct {
			ProjectID string               `json:"project_id"`
			State     string               `json:"state"`
			Progress  verify.Progress      `json:"progress"`
			Summary   *verify.Summary      `json:"summary"`
			Findings  []verify.FindingView `json:"findings"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if resp.Summary == nil || resp.Summary.Vulnerable != 1 || resp.Summary.NotVulnerable != 1 || resp.Summary.Inconclusive != 1 {
			t.Fatalf("summary = %+v, want {1 1 1}", resp.Summary)
		}
		if len(resp.Findings) != 2 || resp.Findings[0].CandidateID != "c-1" || resp.Findings[1].CandidateID != "c-3" {
			t.Fatalf("findings = %+v, want [c-1 c-3]", resp.Findings)
		}
		// Ensure exchanges body is not included in list response.
		if strings.Contains(rec.Body.String(), `"exchanges"`) {
			t.Fatalf("list response must not contain exchanges: %s", rec.Body.String())
		}
	})

	t.Run("undefined_verdict_422", func(t *testing.T) {
		rec := getFindings(pid.String(), "verdict=maybe", testOpToken)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("status = %d body=%s, want 422", rec.Code, rec.Body.String())
		}
	})

	t.Run("precedence_404_before_409_before_422_and_401", func(t *testing.T) {
		// 401 when unauthenticated
		if rec := getFindings(pid.String(), "", ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth = %d, want 401", rec.Code)
		}
		// 404 even with invalid verdict query
		if rec := getFindings(uuid.NewString(), "verdict=maybe", testOpToken); rec.Code != http.StatusNotFound {
			t.Fatalf("unknown project with bad verdict = %d, want 404", rec.Code)
		}
		// 409 in awaiting_approval even with invalid verdict query
		awaitPID := seedProject(t, vh.pool, vh.projectSvc)
		transitionState(t, vh.projectSvc, awaitPID, project.StateInvestigating, project.StateAwaitingApproval)
		rec := getFindings(awaitPID.String(), "verdict=maybe", testOpToken)
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"invalid_state"`) {
			t.Fatalf("awaiting_approval with bad verdict = %d %s, want 409 invalid_state", rec.Code, rec.Body.String())
		}
	})
}

func TestFindingDetailAPI(t *testing.T) {
	ctx := context.Background()
	vh := newVerifyHarness(t, harnessOpts{startRunner: false})

	getDetail := func(projectID, findingID, token string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/projects/"+projectID+"/findings/"+findingID, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		vh.echo.ServeHTTP(rec, req)
		return rec
	}

	pid := seedProject(t, vh.pool, vh.projectSvc)
	otherPID := seedProject(t, vh.pool, vh.projectSvc)
	seedCandidate(t, vh.pool, pid, "c-1", "bola", "GET /orders/1")
	transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval, project.StateVerifying)
	transitionState(t, vh.projectSvc, otherPID, project.StateInvestigating, project.StateAwaitingApproval, project.StateVerifying, project.StateReporting)

	runID := uuid.New()
	now := time.Now().UTC()
	if err := db.WithTx(ctx, vh.pool, func(txCtx context.Context, tx pgx.Tx) error {
		return vh.repo.CreateRunTx(txCtx, tx, verify.Run{
			ID: runID, ProjectID: pid, StartedBy: "op-1", StartedAt: now,
		}, []verify.Item{
			{RunID: runID, CandidateID: "c-1", Ord: 0, Class: "bola", ApprovedPlanHash: "h1"},
		})
	}); err != nil {
		t.Fatal(err)
	}

	findingID := uuid.New()
	idx0, idx1, idx2 := 0, 1, 2
	aud1, aud2, aud3 := uuid.New(), uuid.New(), uuid.New()
	net1, net2, net3 := int64(11), int64(22), int64(33)
	binBytes := []byte{0xff, 0xfe, 0x00, 0x01, 0x80}

	if saved, err := vh.repo.SaveFinding(ctx, verify.FindingRecord{
		ID: findingID, ProjectID: pid, RunID: runID, CandidateID: "c-1",
		Class: "bola", EndpointID: "GET /orders/1", SourceRef: verify.SourceRef{File: "a.go", Line: 10},
		TentativeSeverity: model.SeverityHigh, Verdict: checks.VerdictVulnerable,
		Reasoning: "confirmed with 3 exchanges", PlanHash: "h1",
		StartedAt: now, FinishedAt: now.Add(time.Second),
		Exchanges: []verify.ExchangeRecord{
			{
				Seq: 1, PlanIndex: &idx0, AuthCtx: "userA", AuditExchangeID: &aud1,
				Method: "GET", URL: "https://api.example.com/orders/1",
				HasResponse: true, Status: 200, ResponseBody: []byte(`{"id":1}`),
				StartedAt: now, DurationMS: 15, NetworkDurationMS: &net1,
			},
			{
				Seq: 2, PlanIndex: &idx1, AuthCtx: "userB", AuditExchangeID: &aud2,
				Method: "GET", URL: "https://api.example.com/orders/1",
				HasResponse: true, Status: 200, ResponseBody: binBytes,
				StartedAt: now.Add(time.Millisecond), DurationMS: 25, NetworkDurationMS: &net2,
			},
			{
				Seq: 3, PlanIndex: &idx2, AuthCtx: "anonymous", AuditExchangeID: &aud3,
				Method: "GET", URL: "https://api.example.com/orders/1",
				HasResponse: true, Status: 401, ResponseBody: []byte(`unauthorized`),
				StartedAt: now.Add(2 * time.Millisecond), DurationMS: 35, NetworkDurationMS: &net3,
			},
		},
	}); err != nil || !saved {
		t.Fatalf("SaveFinding: %t %v", saved, err)
	}

	// 1. During verifying -> 409 invalid_state
	if rec := getDetail(pid.String(), findingID.String(), testOpToken); rec.Code != http.StatusConflict {
		t.Fatalf("detail during verifying = %d %s, want 409", rec.Code, rec.Body.String())
	}

	transitionState(t, vh.projectSvc, pid, project.StateReporting)

	// 2. In reporting -> 200 with 3 exchanges in send order, utf8 & base64 bodies, plan_index & audit_exchange_id
	rec := getDetail(pid.String(), findingID.String(), testOpToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("detail in reporting = %d %s, want 200", rec.Code, rec.Body.String())
	}
	var detail verify.FindingDetailView
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatalf("unmarshal detail: %v", err)
	}
	if len(detail.Exchanges) != 3 {
		t.Fatalf("len(exchanges) = %d, want 3", len(detail.Exchanges))
	}
	wantAuditIDs := []string{aud1.String(), aud2.String(), aud3.String()}
	for i, ex := range detail.Exchanges {
		if ex.Seq != i+1 || ex.PlanIndex == nil || *ex.PlanIndex != i {
			t.Fatalf("exchange[%d] seq/plan_index unexpected: %+v", i, ex)
		}
		if ex.AuditExchangeID == nil || *ex.AuditExchangeID != wantAuditIDs[i] {
			t.Fatalf("exchange[%d] audit_exchange_id = %v, want %s", i, ex.AuditExchangeID, wantAuditIDs[i])
		}
	}
	if detail.Exchanges[0].Response.BodyEncoding != "utf8" || detail.Exchanges[0].Response.Body != `{"id":1}` {
		t.Fatalf("exchange 0 body = %+v, want utf8", detail.Exchanges[0].Response)
	}
	wantB64 := base64.StdEncoding.EncodeToString(binBytes)
	if detail.Exchanges[1].Response.BodyEncoding != "base64" || detail.Exchanges[1].Response.Body != wantB64 {
		t.Fatalf("exchange 1 body = %+v, want base64 %q", detail.Exchanges[1].Response, wantB64)
	}

	// 3. Finding ID from another project -> 404
	if rec := getDetail(otherPID.String(), findingID.String(), testOpToken); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-project finding detail = %d, want 404", rec.Code)
	}

	// 4. Non-existent finding ID -> 404
	if rec := getDetail(pid.String(), uuid.NewString(), testOpToken); rec.Code != http.StatusNotFound {
		t.Fatalf("missing finding detail = %d, want 404", rec.Code)
	}
}
