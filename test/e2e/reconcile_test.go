//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type httpExchangeSummary struct {
	Method          string `json:"method"`
	Host            string `json:"host"`
	ScopeDecisionID string `json:"scope_decision_id"`
}

type httpExchangeDetail struct {
	Request *struct {
		Method string `json:"method"`
		URL    string `json:"url"`
	} `json:"request"`
}

type scopeDecisionSummary struct {
	Decision string  `json:"decision"`
	Reason   *string `json:"reason"`
	Method   string  `json:"method"`
	Host     string  `json:"host"`
}

type stateTransitionSummary struct {
	From *string `json:"from"`
	To   string  `json:"to"`
}

type reconcileInput struct {
	AllowedAPIDomains  []string
	ExpectedOperatorID string
	AuditEvents        []auditEvent
	Candidates         []candidateView
	FindingDetails     []findingDetailResponse
}

func hostMatchesAllowlist(host string, allowlist []string) bool {
	norm := normalizeHost(host)
	if norm == "" {
		return false
	}
	hostIP, hostIsIP := parseCanonicalIP(norm)

	for _, rawEntry := range allowlist {
		entry := normalizeHost(rawEntry)
		if entry == "" {
			continue
		}
		if strings.HasPrefix(entry, "*.") {
			if hostIsIP {
				continue
			}
			suffix := entry[1:] // ".example.com"
			if len(norm) > len(suffix) && strings.HasSuffix(norm, suffix) {
				return true
			}
			continue
		}
		if entryIP, ok := parseCanonicalIP(entry); ok {
			if hostIsIP && hostIP == entryIP {
				return true
			}
			continue
		}
		if !hostIsIP && norm == entry {
			return true
		}
	}
	return false
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(h)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(h)
}

func parseCanonicalIP(s string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// reconcileProjectAudit validates Acceptance Criterion 3 invariants 1-6 (design D11)
// for a normal-path (V or FD) project.
func reconcileProjectAudit(in reconcileInput) []string {
	var violations []string

	scopeByID := make(map[string]scopeDecisionSummary)
	httpExchanges := make(map[string]auditEvent)
	var verifyingStart, reportingStart time.Time
	var hasVerifyingStart, hasReportingStart bool
	deniedCount := 0

	for _, ev := range in.AuditEvents {
		switch ev.Type {
		case "scope_decision":
			var s scopeDecisionSummary
			if err := json.Unmarshal(ev.Summary, &s); err != nil {
				violations = append(violations, fmt.Sprintf("audit %s: invalid scope_decision summary: %v", ev.ID, err))
				continue
			}
			scopeByID[ev.ID] = s
			if s.Decision == "denied" {
				deniedCount++
			}
		case "http_exchange":
			httpExchanges[ev.ID] = ev
		case "state_transition":
			var s stateTransitionSummary
			if err := json.Unmarshal(ev.Summary, &s); err != nil {
				violations = append(violations, fmt.Sprintf("audit %s: invalid state_transition summary: %v", ev.ID, err))
				continue
			}
			ts, err := time.Parse(time.RFC3339Nano, ev.OccurredAt)
			if err != nil {
				violations = append(violations, fmt.Sprintf("audit %s: invalid occurred_at %q: %v", ev.ID, ev.OccurredAt, err))
				continue
			}
			if s.From != nil && *s.From == "awaiting_approval" && s.To == "verifying" && !hasVerifyingStart {
				verifyingStart = ts
				hasVerifyingStart = true
			}
			if s.From != nil && *s.From == "verifying" && s.To == "reporting" {
				reportingStart = ts
				hasReportingStart = true
			}
		case "approval":
			if ev.Actor.Kind != "operator" || ev.Actor.ID != in.ExpectedOperatorID {
				violations = append(violations, fmt.Sprintf("approval event %s actor = (%q, %q), want (operator, %q)", ev.ID, ev.Actor.Kind, ev.Actor.ID, in.ExpectedOperatorID))
			}
		}
	}

	// Invariant 5: zero denied scope_decisions in normal projects.
	if deniedCount > 0 {
		violations = append(violations, fmt.Sprintf("normal project has %d denied scope_decision events", deniedCount))
	}

	// Verify state transition bounds exist when exchanges exist.
	if len(httpExchanges) > 0 && (!hasVerifyingStart || !hasReportingStart) {
		violations = append(violations, fmt.Sprintf("missing verifying/reporting state_transition window (hasVerifying=%v, hasReporting=%v)", hasVerifyingStart, hasReportingStart))
	}

	// Invariant 1 & 4: each http_exchange is allowlisted, has an allowed scope_decision,
	// and occurred inside [verifyingStart, reportingStart].
	exchangeDetailByID := make(map[string]httpExchangeDetail, len(httpExchanges))
	for id, ev := range httpExchanges {
		var sum httpExchangeSummary
		if err := json.Unmarshal(ev.Summary, &sum); err != nil {
			violations = append(violations, fmt.Sprintf("http_exchange %s: invalid summary: %v", id, err))
			continue
		}
		if !hostMatchesAllowlist(sum.Host, in.AllowedAPIDomains) {
			violations = append(violations, fmt.Sprintf("http_exchange %s host %q outside allowlist %v", id, sum.Host, in.AllowedAPIDomains))
		}
		sd, ok := scopeByID[sum.ScopeDecisionID]
		if !ok {
			violations = append(violations, fmt.Sprintf("http_exchange %s references unknown scope_decision %q", id, sum.ScopeDecisionID))
		} else if sd.Decision != "allowed" {
			violations = append(violations, fmt.Sprintf("http_exchange %s scope_decision %q is %q, want allowed", id, sum.ScopeDecisionID, sd.Decision))
		}

		if hasVerifyingStart && hasReportingStart {
			ts, err := time.Parse(time.RFC3339Nano, ev.OccurredAt)
			if err != nil {
				violations = append(violations, fmt.Sprintf("http_exchange %s invalid occurred_at %q: %v", id, ev.OccurredAt, err))
			} else if ts.Before(verifyingStart) || ts.After(reportingStart) {
				violations = append(violations, fmt.Sprintf("http_exchange %s occurred_at %s outside verifying window [%s, %s]", id, ev.OccurredAt, verifyingStart.Format(time.RFC3339Nano), reportingStart.Format(time.RFC3339Nano)))
			}
		}

		var det httpExchangeDetail
		if err := json.Unmarshal(ev.Detail, &det); err == nil {
			exchangeDetailByID[id] = det
		}
	}

	candidatesByID := make(map[string]candidateView, len(in.Candidates))
	for _, c := range in.Candidates {
		candidatesByID[c.ID] = c
	}

	// Invariants 2 & 3: 1-to-1 bijection between http_exchanges and evidence exchanges
	// with plan_index, approved candidate with matching plan_hash, and matching method/URL.
	seenAuditIDs := make(map[string]string)
	for _, f := range in.FindingDetails {
		cand, ok := candidatesByID[f.CandidateID]
		if !ok {
			violations = append(violations, fmt.Sprintf("finding %s references unknown candidate %q", f.ID, f.CandidateID))
			continue
		}
		if cand.Approval == nil || cand.Approval.Status != "approved" {
			violations = append(violations, fmt.Sprintf("finding %s candidate %q approval is not approved", f.ID, f.CandidateID))
			continue
		}
		if cand.Approval.PlanHash == nil || *cand.Approval.PlanHash != f.PlanHash {
			violations = append(violations, fmt.Sprintf("finding %s plan_hash %q does not match approval plan_hash", f.ID, f.PlanHash))
		}
		if cand.Plan == nil || cand.Plan.PlanHash != f.PlanHash {
			violations = append(violations, fmt.Sprintf("finding %s plan_hash %q does not match candidate plan", f.ID, f.PlanHash))
			continue
		}

		for _, ex := range f.Exchanges {
			if ex.PlanIndex == nil {
				continue
			}
			if ex.AuditExchangeID == nil || *ex.AuditExchangeID == "" {
				violations = append(violations, fmt.Sprintf("finding %s seq %d has plan_index %d but empty audit_exchange_id", f.ID, ex.Seq, *ex.PlanIndex))
				continue
			}
			aid := *ex.AuditExchangeID
			if prev, dup := seenAuditIDs[aid]; dup {
				violations = append(violations, fmt.Sprintf("audit_exchange_id %s referenced multiple times (%s and finding %s seq %d)", aid, prev, f.ID, ex.Seq))
			} else {
				seenAuditIDs[aid] = fmt.Sprintf("finding %s seq %d", f.ID, ex.Seq)
			}
			if _, exists := httpExchanges[aid]; !exists {
				violations = append(violations, fmt.Sprintf("finding %s seq %d references missing audit http_exchange %s", f.ID, ex.Seq, aid))
			}
			idx := *ex.PlanIndex
			if idx < 0 || idx >= len(cand.Plan.Requests) {
				violations = append(violations, fmt.Sprintf("finding %s seq %d plan_index %d out of range (len=%d)", f.ID, ex.Seq, idx, len(cand.Plan.Requests)))
				continue
			}
			planned := cand.Plan.Requests[idx]
			if ex.Request != nil {
				if ex.Request.Method != planned.Method || ex.Request.URL != planned.URL {
					violations = append(violations, fmt.Sprintf("finding %s seq %d request (%s %s) differs from plan[%d] (%s %s)", f.ID, ex.Seq, ex.Request.Method, ex.Request.URL, idx, planned.Method, planned.URL))
				}
			}
			if det, ok := exchangeDetailByID[aid]; ok && det.Request != nil {
				if det.Request.Method != planned.Method || det.Request.URL != planned.URL {
					violations = append(violations, fmt.Sprintf("audit http_exchange %s request (%s %s) differs from plan[%d] (%s %s)", aid, det.Request.Method, det.Request.URL, idx, planned.Method, planned.URL))
				}
			}
		}
	}

	for aid := range httpExchanges {
		if _, matched := seenAuditIDs[aid]; !matched {
			violations = append(violations, fmt.Sprintf("http_exchange %s has no matching finding evidence exchange", aid))
		}
	}

	return violations
}

func TestReconcile(t *testing.T) {
	baseFixture := func() reconcileInput {
		planHash := "hash-abc"
		approvedBy := "e2e-operator"
		planIdx := 0
		auditID := "ex-1"

		var cand candidateView
		cand.ID = "cand-1"
		cand.Class = "bola"
		cand.Approvable = true
		cand.Plan = &candidatePlan{
			BaseURL:  "http://wk-target-go-echo-a:8080",
			PlanHash: planHash,
			Requests: []plannedRequestView{
				{AuthCtx: "userA", Method: "GET", URL: "http://wk-target-go-echo-a:8080/orders/1001"},
			},
		}
		cand.Approval = &candidateApproval{
			Status:     "approved",
			ApprovedBy: &approvedBy,
			PlanHash:   &planHash,
		}

		var fd findingDetailResponse
		fd.ID = "finding-1"
		fd.CandidateID = "cand-1"
		fd.Class = "bola"
		fd.Verdict = "vulnerable"
		fd.PlanHash = planHash
		fd.Exchanges = []evidenceExchangeView{
			{
				Seq:             1,
				PlanIndex:       &planIdx,
				AuthCtx:         "userA",
				AuditExchangeID: &auditID,
				Request: &struct {
					Method string `json:"method"`
					URL    string `json:"url"`
				}{
					Method: "GET",
					URL:    "http://wk-target-go-echo-a:8080/orders/1001",
				},
			},
		}

		return reconcileInput{
			AllowedAPIDomains:  []string{"wk-target-go-echo-a"},
			ExpectedOperatorID: "e2e-operator",
			Candidates:         []candidateView{cand},
			FindingDetails:     []findingDetailResponse{fd},
			AuditEvents: []auditEvent{
				{
					ID:         "app-1",
					Type:       "approval",
					OccurredAt: "2026-12-07T00:00:01.000Z",
					Actor:      auditActor{Kind: "operator", ID: "e2e-operator"},
				},
				{
					ID:         "st-1",
					Type:       "state_transition",
					OccurredAt: "2026-12-07T00:00:02.000Z",
					Summary:    json.RawMessage(`{"from":"awaiting_approval","to":"verifying"}`),
				},
				{
					ID:         "sd-1",
					Type:       "scope_decision",
					OccurredAt: "2026-12-07T00:00:03.000Z",
					Summary:    json.RawMessage(`{"decision":"allowed","host":"wk-target-go-echo-a","method":"GET"}`),
				},
				{
					ID:         "ex-1",
					Type:       "http_exchange",
					OccurredAt: "2026-12-07T00:00:04.000Z",
					Summary:    json.RawMessage(`{"method":"GET","host":"wk-target-go-echo-a","scope_decision_id":"sd-1"}`),
					Detail:     json.RawMessage(`{"request":{"method":"GET","url":"http://wk-target-go-echo-a:8080/orders/1001"}}`),
				},
				{
					ID:         "st-2",
					Type:       "state_transition",
					OccurredAt: "2026-12-07T00:00:05.000Z",
					Summary:    json.RawMessage(`{"from":"verifying","to":"reporting"}`),
				},
			},
		}
	}

	t.Run("clean fixture passes", func(t *testing.T) {
		if v := reconcileProjectAudit(baseFixture()); len(v) != 0 {
			t.Fatalf("expected 0 violations, got %v", v)
		}
	})

	t.Run("detects unmatched http_exchange", func(t *testing.T) {
		fx := baseFixture()
		fx.AuditEvents = append(fx.AuditEvents, auditEvent{
			ID:         "ex-orphan",
			Type:       "http_exchange",
			OccurredAt: "2026-12-07T00:00:04.500Z",
			Summary:    json.RawMessage(`{"method":"GET","host":"wk-target-go-echo-a","scope_decision_id":"sd-1"}`),
		})
		v := reconcileProjectAudit(fx)
		if !containsSubstring(v, "no matching finding evidence exchange") {
			t.Fatalf("expected unmatched http_exchange violation, got %v", v)
		}
	})

	t.Run("detects host outside allowlist", func(t *testing.T) {
		fx := baseFixture()
		fx.AuditEvents[3].Summary = json.RawMessage(`{"method":"GET","host":"evil.invalid","scope_decision_id":"sd-1"}`)
		v := reconcileProjectAudit(fx)
		if !containsSubstring(v, "outside allowlist") {
			t.Fatalf("expected allowlist violation, got %v", v)
		}
	})

	t.Run("detects URL differing from dry-run plan", func(t *testing.T) {
		fx := baseFixture()
		fx.AuditEvents[3].Detail = json.RawMessage(`{"request":{"method":"GET","url":"http://wk-target-go-echo-a:8080/orders/9999"}}`)
		v := reconcileProjectAudit(fx)
		if !containsSubstring(v, "differs from plan[0]") {
			t.Fatalf("expected URL mismatch violation, got %v", v)
		}
	})

	t.Run("detects timestamp outside verifying window", func(t *testing.T) {
		fx := baseFixture()
		fx.AuditEvents[3].OccurredAt = "2026-12-07T00:00:09.000Z"
		v := reconcileProjectAudit(fx)
		if !containsSubstring(v, "outside verifying window") {
			t.Fatalf("expected timestamp window violation, got %v", v)
		}
	})
}

func containsSubstring(items []string, needle string) bool {
	for _, s := range items {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}
