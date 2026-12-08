package verify_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/verify"
)

// TestVerify_AuditMatchesFindings mechanically verifies Phase 1 Acceptance
// Criterion 3: every http_exchange in audit_events corresponds 1-to-1 with an
// evidence exchange carrying a non-null plan_index on an approved candidate's
// finding, and unapproved / unplanned requests are never delivered to the target.
func TestVerify_AuditMatchesFindings(t *testing.T) {
	ctx := context.Background()

	var (
		mu       sync.Mutex
		received []string
	)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		received = append(received, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"o-1","owner":"userB"}`))
	}))
	defer target.Close()

	// Normal check sends its 2 planned requests and returns vulnerable.
	normalChk := &fakeCheck{
		class: model.VulnClass("bola"),
		verifyFn: func(vCtx context.Context, _ checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
			for _, p := range []struct{ auth, path string }{
				{"userA", "/orders/1"},
				{"anonymous", "/orders/1"},
			} {
				req, err := checks.NewRequest(vCtx, checks.PlannedRequest{
					AuthCtx: p.auth,
					Method:  http.MethodGet,
					URL:     env.BaseURL.String() + p.path,
				})
				if err != nil {
					return checks.VerdictInconclusive, checks.Evidence{}, err
				}
				resp, err := send.Do(vCtx, req)
				if err != nil {
					return checks.VerdictInconclusive, checks.Evidence{}, err
				}
				_ = resp.Body.Close()
			}
			return checks.VerdictVulnerable, checks.Evidence{Reasoning: "cross-subject access confirmed"}, nil
		},
	}

	// Rogue check sends 1 planned request, then attempts 1 unplanned request.
	rogueChk := &fakeCheck{
		class: model.VulnClass("sqli"),
		verifyFn: func(vCtx context.Context, _ checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
			req1, _ := checks.NewRequest(vCtx, checks.PlannedRequest{
				AuthCtx: "anonymous",
				Method:  http.MethodGet,
				URL:     env.BaseURL.String() + "/search?q=1",
			})
			if resp, err := send.Do(vCtx, req1); err == nil {
				_ = resp.Body.Close()
			}
			// Unplanned request — must be rejected before Scope Gate.
			req2, _ := checks.NewRequest(vCtx, checks.PlannedRequest{
				AuthCtx: "anonymous",
				Method:  http.MethodGet,
				URL:     env.BaseURL.String() + "/secret-unplanned",
			})
			if resp2, err2 := send.Do(vCtx, req2); err2 == nil && resp2 != nil {
				_ = resp2.Body.Close()
			}
			return checks.VerdictVulnerable, checks.Evidence{Reasoning: "rogue claim"}, nil
		},
	}

	vh := newVerifyHarness(t, harnessOpts{
		checks:      []checks.Check{normalChk, rogueChk},
		startRunner: true,
	})

	pid := seedProject(t, vh.pool, vh.projectSvc, localMeta(target.URL, 50, 4))
	if _, err := vh.authSvc.Register(ctx, pid, "op-1", authctx.RegisterInput{
		Name:   "userA",
		Kind:   authctx.KindBearer,
		Secret: authctx.NewSecretString("tok-acceptance-userA"),
	}); err != nil {
		t.Fatalf("Register userA: %v", err)
	}
	transitionState(t, vh.projectSvc, pid, project.StateInvestigating, project.StateAwaitingApproval)

	credsUserA := []plan.CredBinding{{
		AuthCtx: "userA",
		Headers: []plan.HeaderDisplay{{Name: "Authorization", Value: "Bearer {{auth:userA}}"}},
	}}

	approvedSet := map[string]bool{
		"c-ok":    true,
		"c-rogue": true,
	}

	// 1. Approved normal candidate
	seedApprovedCandidate(t, vh.pool, pid, "c-ok", "bola", "GET /orders/{id}", target.URL,
		[]checks.PlannedRequest{
			{AuthCtx: "userA", Method: "GET", URL: target.URL + "/orders/1"},
			{AuthCtx: "anonymous", Method: "GET", URL: target.URL + "/orders/1"},
		}, credsUserA, false, true)

	// 2. Approved rogue candidate (attempts an unplanned send)
	seedApprovedCandidate(t, vh.pool, pid, "c-rogue", "sqli", "GET /search", target.URL,
		[]checks.PlannedRequest{
			{AuthCtx: "anonymous", Method: "GET", URL: target.URL + "/search?q=1"},
		}, nil, false, true)

	// 3. Unapproved candidate (must never be sent)
	seedApprovedCandidate(t, vh.pool, pid, "c-unapproved", "bola", "GET /unapproved", target.URL,
		[]checks.PlannedRequest{
			{AuthCtx: "anonymous", Method: "GET", URL: target.URL + "/unapproved-never-send"},
		}, nil, false, false)

	_ = vh.startVerify(t, pid)
	vh.waitForState(t, pid, project.StateReporting)

	// Verify target never received unapproved or unplanned requests.
	mu.Lock()
	gotReceived := append([]string(nil), received...)
	mu.Unlock()
	for _, r := range gotReceived {
		if r == "GET /unapproved-never-send" || r == "GET /secret-unplanned" {
			t.Fatalf("target received forbidden request %q (all: %v)", r, gotReceived)
		}
	}
	if len(gotReceived) != 3 {
		t.Fatalf("target received %d requests (%v), want 3 (2 from c-ok + 1 from c-rogue)", len(gotReceived), gotReceived)
	}

	// Fetch all http_exchange audit events.
	auditEvents, err := vh.auditStore.List(ctx, vh.pool, audit.ListFilter{
		ProjectID: pid,
		Types:     []audit.EventType{audit.TypeHTTPExchange},
		Limit:     100,
	})
	if err != nil {
		t.Fatalf("auditStore.List: %v", err)
	}
	if len(auditEvents) != 3 {
		t.Fatalf("audit http_exchange events = %d, want 3", len(auditEvents))
	}

	// Fetch all findings via HTTP API and inspect every exchange via detail API.
	listRec := httptest.NewRecorder()
	listReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/projects/"+pid.String()+"/findings", nil)
	listReq.Header.Set("Authorization", "Bearer "+testOpToken)
	vh.echo.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("GET /findings = %d %s", listRec.Code, listRec.Body.String())
	}
	var listResp struct {
		Findings []verify.FindingView `json:"findings"`
	}
	if uErr := json.Unmarshal(listRec.Body.Bytes(), &listResp); uErr != nil {
		t.Fatal(uErr)
	}
	if len(listResp.Findings) != 2 {
		t.Fatalf("findings count = %d, want 2 (approved only)", len(listResp.Findings))
	}

	type matchRef struct {
		candidateID string
		planIndex   *int
	}
	evidenceByAuditID := make(map[string][]matchRef)
	for _, f := range listResp.Findings {
		if !approvedSet[f.CandidateID] {
			t.Fatalf("finding created for unapproved candidate %q", f.CandidateID)
		}
		detRec := httptest.NewRecorder()
		detReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/projects/"+pid.String()+"/findings/"+f.ID, nil)
		detReq.Header.Set("Authorization", "Bearer "+testOpToken)
		vh.echo.ServeHTTP(detRec, detReq)
		if detRec.Code != http.StatusOK {
			t.Fatalf("GET /findings/%s = %d %s", f.ID, detRec.Code, detRec.Body.String())
		}
		var det verify.FindingDetailView
		if uErr := json.Unmarshal(detRec.Body.Bytes(), &det); uErr != nil {
			t.Fatal(uErr)
		}
		for _, ex := range det.Exchanges {
			if ex.AuditExchangeID != nil {
				evidenceByAuditID[*ex.AuditExchangeID] = append(evidenceByAuditID[*ex.AuditExchangeID], matchRef{
					candidateID: det.CandidateID,
					planIndex:   ex.PlanIndex,
				})
			}
		}
	}

	// Every audit http_exchange ID must appear in exactly 1 approved finding's
	// evidence exchange with a non-nil plan_index.
	for _, ev := range auditEvents {
		id := ev.ID.String()
		refs := evidenceByAuditID[id]
		if len(refs) != 1 {
			t.Fatalf("audit http_exchange %s matched %d evidence exchanges, want exactly 1", id, len(refs))
		}
		if refs[0].planIndex == nil {
			t.Fatalf("audit http_exchange %s matched evidence exchange with nil plan_index", id)
		}
		if !approvedSet[refs[0].candidateID] {
			t.Fatalf("audit http_exchange %s belonged to unapproved candidate %q", id, refs[0].candidateID)
		}
	}
	if len(evidenceByAuditID) != len(auditEvents) {
		t.Fatalf("evidence references %d distinct audit IDs, audit store has %d", len(evidenceByAuditID), len(auditEvents))
	}

	// Ensure outside_approved_plan scope_decision was audited for c-rogue.
	decisions, err := vh.auditStore.List(ctx, vh.pool, audit.ListFilter{
		ProjectID: pid,
		Types:     []audit.EventType{audit.TypeScopeDecision},
		Limit:     100,
	})
	if err != nil {
		t.Fatal(err)
	}
	foundOutsidePlan := false
	for _, d := range decisions {
		var sum map[string]any
		_ = json.Unmarshal(d.Summary, &sum)
		if sum["decision"] == "denied" && sum["reason"] == audit.ReasonOutsideApprovedPlan && sum["candidate_id"] == "c-rogue" {
			foundOutsidePlan = true
		}
	}
	if !foundOutsidePlan {
		t.Fatal("expected denied scope_decision with reason outside_approved_plan for c-rogue")
	}
}
