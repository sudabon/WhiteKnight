package report

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/project"
)

type fakeFindingsSource struct {
	items []FindingInput
	err   error
}

func (f fakeFindingsSource) Findings(context.Context, uuid.UUID) ([]FindingInput, error) {
	return f.items, f.err
}

type fakeStatusSource struct {
	items map[string]CandidateStatusInput
	err   error
}

func (f fakeStatusSource) CandidateStatuses(context.Context, uuid.UUID) (map[string]CandidateStatusInput, error) {
	return f.items, f.err
}

type fakeInvestigationSource struct {
	inv *InvestigationInput
	err error
}

func (f fakeInvestigationSource) Investigation(context.Context, uuid.UUID) (*InvestigationInput, error) {
	return f.inv, f.err
}

type fakeAuthInfoSource struct {
	items []AuthContextInfoInput
	err   error
}

func (f fakeAuthInfoSource) AuthContextInfos(context.Context, uuid.UUID) ([]AuthContextInfoInput, error) {
	return f.items, f.err
}

func sampleProject(id uuid.UUID) *project.Project {
	created := project.StateCreated
	investigating := project.StateInvestigating
	awaiting := project.StateAwaitingApproval
	verifying := project.StateVerifying
	base := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	return &project.Project{
		ID:                id,
		Name:              "shop-api",
		StartURL:          "https://api.example.com",
		AllowedAPIDomains: []string{"api.example.com"},
		State:             project.StateReporting,
		Transitions: []project.Transition{
			{From: nil, To: project.StateCreated, At: project.Timestamp(base), Actor: "alice"},
			{From: &created, To: project.StateInvestigating, At: project.Timestamp(base.Add(5 * time.Minute)), Actor: "alice"},
			{From: &investigating, To: project.StateAwaitingApproval, At: project.Timestamp(base.Add(10 * time.Minute)), Actor: "system"},
			{From: &awaiting, To: project.StateVerifying, At: project.Timestamp(base.Add(15 * time.Minute)), Actor: "alice"},
			{From: &verifying, To: project.StateReporting, At: project.Timestamp(base.Add(25 * time.Minute)), Actor: "system"},
		},
	}
}

func TestCollectClassificationAndOrder(t *testing.T) {
	t.Parallel()

	projID := uuid.New()
	proj := sampleProject(projID)

	// Mix 1 vulnerable, 1 inconclusive, 2 not_vulnerable first for spec scenario check.
	t.Run("mixed_verdicts_exclude_not_vulnerable_details", func(t *testing.T) {
		t.Parallel()
		c := NewCollector(CollectorDeps{
			Findings: fakeFindingsSource{
				items: []FindingInput{
					{
						CandidateID:       "cand-vuln",
						Class:             "bola",
						EndpointID:        "GET /orders/{id}",
						Source:            &SourceLocation{File: "handler.go", Line: 42},
						Verdict:           VerdictVulnerable,
						Reasoning:         "userB read userA order",
						EvidenceAvailable: true,
						Exchanges: []ExchangeInput{
							{Seq: 2, AuthContext: "userB", Request: &RawHTTPRequest{Method: "GET", URL: "https://api.example.com/orders/1"}, Response: &RawHTTPResponse{Status: 200}},
							{Seq: 1, AuthContext: "anonymous", Request: &RawHTTPRequest{Method: "GET", URL: "https://api.example.com/orders/1"}, Response: &RawHTTPResponse{Status: 401}},
						},
					},
					{
						CandidateID:       "cand-inc",
						Class:             "injection_sqli",
						EndpointID:        "GET /search",
						Source:            &SourceLocation{File: "search.go", Line: 10},
						TentativeSeverity: "high",
						Verdict:           VerdictInconclusive,
						ReasonCode:        "verify_timeout",
						Reasoning:         "baseline timed out",
						LLMNote:           &VerificationNoteInput{Origin: "llm", Text: "check slow query"},
						EvidenceAvailable: true,
					},
					{
						CandidateID:       "cand-nv-1",
						Class:             "bola",
						EndpointID:        "GET /secret-nv-endpoint-1",
						Verdict:           VerdictNotVulnerable,
						Reasoning:         "NOT_VULNERABLE_SECRET_1",
						EvidenceAvailable: true,
					},
					{
						CandidateID:       "cand-nv-2",
						Class:             "injection_sqli",
						EndpointID:        "GET /secret-nv-endpoint-2",
						Verdict:           VerdictNotVulnerable,
						Reasoning:         "NOT_VULNERABLE_SECRET_2",
						EvidenceAvailable: true,
					},
				},
			},
			Investigation: fakeInvestigationSource{
				inv: &InvestigationInput{
					Endpoints: []EndpointInput{
						{ID: "GET /orders/{id}", Method: "GET", Path: "/orders/{id}", Handler: &SourceLocation{File: "handler.go", Line: 40}},
					},
					Candidates: []CandidateInput{
						{ID: "cand-vuln", Class: "bola", EndpointID: "GET /orders/{id}", Source: &SourceLocation{File: "handler.go", Line: 42}, Rationale: "no owner check", TentativeSeverity: "high"},
						{ID: "cand-inc", Class: "injection_sqli", EndpointID: "GET /search", Source: &SourceLocation{File: "search.go", Line: 10}, Rationale: "raw SQL", TentativeSeverity: "high"},
						{ID: "cand-nv-1", Class: "bola", EndpointID: "GET /secret-nv-endpoint-1"},
						{ID: "cand-nv-2", Class: "injection_sqli", EndpointID: "GET /secret-nv-endpoint-2"},
					},
				},
			},
			Secrets: mask.NoSecrets{},
		})

		doc, _, err := c.Collect(t.Context(), CollectParams{
			Project:     proj,
			Generation:  1,
			GeneratedAt: time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC),
			GeneratedBy: "alice",
		})
		if err != nil {
			t.Fatalf("Collect() error = %v", err)
		}
		if doc.Summary.Vulnerable != 1 || doc.Summary.Inconclusive != 1 || doc.Summary.NotVulnerable != 2 {
			t.Fatalf("summary = %+v, want 1/1/2", doc.Summary)
		}
		if len(doc.Findings) != 1 || doc.Findings[0].CandidateID != "cand-vuln" {
			t.Fatalf("Findings = %+v", doc.Findings)
		}
		if len(doc.InconclusiveFindings) != 1 || doc.InconclusiveFindings[0].CandidateID != "cand-inc" {
			t.Fatalf("InconclusiveFindings = %+v", doc.InconclusiveFindings)
		}
		// Exchanges must be sorted by Seq ascending.
		exs := doc.Findings[0].Evidence.Exchanges
		if len(exs) != 2 || exs[0].Seq != 1 || exs[1].Seq != 2 {
			t.Errorf("exchanges seq order = %+v, want 1, 2", exs)
		}
		// not_vulnerable details must not appear anywhere in Document JSON.
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"cand-nv-1", "cand-nv-2", "secret-nv-endpoint-1", "NOT_VULNERABLE_SECRET_1"} {
			if strings.Contains(string(raw), forbidden) {
				t.Errorf("not_vulnerable detail %q leaked into Document", forbidden)
			}
		}
	})

	t.Run("tie_breaker_order_matches_golden", func(t *testing.T) {
		t.Parallel()
		c := NewCollector(CollectorDeps{
			Findings: fakeFindingsSource{
				items: []FindingInput{
					{CandidateID: "bola-b-1", Class: "bola", EndpointID: "GET /b", Verdict: VerdictVulnerable, EvidenceAvailable: true, Exchanges: []ExchangeInput{{Seq: 1, AuthContext: "userA", Response: &RawHTTPResponse{Status: 200}}}},
					{CandidateID: "bola-a-2", Class: "bola", EndpointID: "GET /a", Verdict: VerdictVulnerable, EvidenceAvailable: true, Exchanges: []ExchangeInput{{Seq: 1, AuthContext: "userA", Response: &RawHTTPResponse{Status: 200}}}},
					{CandidateID: "bola-a-1", Class: "bola", EndpointID: "GET /a", Verdict: VerdictVulnerable, EvidenceAvailable: true, Exchanges: []ExchangeInput{{Seq: 1, AuthContext: "userA", Response: &RawHTTPResponse{Status: 200}}}},
					{CandidateID: "sqli-auth", Class: "injection_sqli", EndpointID: "GET /z", Verdict: VerdictVulnerable, EvidenceAvailable: true, Exchanges: []ExchangeInput{{Seq: 1, AuthContext: "userA", Response: &RawHTTPResponse{Status: 200}}}},
					{CandidateID: "sqli-anon", Class: "injection_sqli", EndpointID: "GET /z", Verdict: VerdictVulnerable, EvidenceAvailable: true, Exchanges: []ExchangeInput{{Seq: 1, AuthContext: "anonymous", Response: &RawHTTPResponse{Status: 200}}}},
					{CandidateID: "sqli-inc-1", Class: "injection_sqli", EndpointID: "GET /m", Verdict: VerdictInconclusive, EvidenceAvailable: true},
					{CandidateID: "bola-inc-1", Class: "bola", EndpointID: "GET /z", Verdict: VerdictInconclusive, EvidenceAvailable: true},
					{CandidateID: "nv-1", Class: "bola", EndpointID: "GET /nv1", Verdict: VerdictNotVulnerable, EvidenceAvailable: true},
					{CandidateID: "nv-2", Class: "bola", EndpointID: "GET /nv2", Verdict: VerdictNotVulnerable, EvidenceAvailable: true},
				},
			},
			Secrets: mask.NoSecrets{},
		})

		doc, _, err := c.Collect(t.Context(), CollectParams{
			Project:     proj,
			Generation:  1,
			GeneratedAt: time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC),
			GeneratedBy: "alice",
		})
		if err != nil {
			t.Fatalf("Collect() error = %v", err)
		}

		type orderSummary struct {
			VulnerableIDs   []string `json:"vulnerable_ids"`
			InconclusiveIDs []string `json:"inconclusive_ids"`
			Summary         Counts   `json:"summary"`
		}
		got := orderSummary{
			Summary: doc.Summary.Counts(),
		}
		for _, f := range doc.Findings {
			got.VulnerableIDs = append(got.VulnerableIDs, f.CandidateID)
		}
		for _, f := range doc.InconclusiveFindings {
			got.InconclusiveIDs = append(got.InconclusiveIDs, f.CandidateID)
		}
		gotJSON, err := json.MarshalIndent(got, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		wantBytes, err := os.ReadFile(filepath.Join("testdata", "collect_order_golden.json"))
		if err != nil {
			t.Fatal(err)
		}
		if string(gotJSON)+"\n" != string(wantBytes) {
			t.Errorf("order mismatch:\ngot:\n%s\nwant:\n%s", string(gotJSON), string(wantBytes))
		}
	})
}

func TestCollectCoverage(t *testing.T) {
	t.Parallel()

	proj := sampleProject(uuid.New())

	t.Run("warnings_truncation_and_unverified_precedence", func(t *testing.T) {
		t.Parallel()
		warnings := make([]WarningInput, 0, 1001)
		warnings = append(warnings,
			WarningInput{Code: "unsupported_route_pattern", Message: "dynamic route", File: "routes.go", Line: 30},
			WarningInput{Code: "endpoint_without_handler", Message: "no handler found", EndpointID: "GET /reports"},
		)
		for i := 2; i < 1001; i++ {
			warnings = append(warnings, WarningInput{
				Code:    "extra_warning",
				Message: fmt.Sprintf("extra %d", i),
			})
		}

		c := NewCollector(CollectorDeps{
			Findings: fakeFindingsSource{
				items: []FindingInput{
					{CandidateID: "c-verified", Class: "bola", EndpointID: "GET /orders/{id}", Verdict: VerdictVulnerable, EvidenceAvailable: true},
				},
			},
			Investigation: fakeInvestigationSource{
				inv: &InvestigationInput{
					Endpoints: []EndpointInput{
						{ID: "GET /orders/{id}", Method: "GET", Path: "/orders/{id}", Handler: &SourceLocation{File: "handler.go", Line: 10}},
						{ID: "GET /reports", Method: "GET", Path: "/reports", Handler: nil},
					},
					Candidates: []CandidateInput{
						{ID: "c-verified", Class: "bola", EndpointID: "GET /orders/{id}"},
						{ID: "c-not-approved", Class: "bola", EndpointID: "GET /orders/{id}"},
						{ID: "c-not-plannable", Class: "bola", EndpointID: "GET /items/{id}"},
						{ID: "c-not-approvable", Class: "injection_sqli", EndpointID: "GET /reports"},
					},
					Warnings: warnings,
				},
			},
			Statuses: fakeStatusSource{
				items: map[string]CandidateStatusInput{
					"c-verified":       {CandidateID: "c-verified", Approved: true, Approvable: true},
					"c-not-approved":   {CandidateID: "c-not-approved", Approved: false, Approvable: true},
					"c-not-plannable":  {CandidateID: "c-not-plannable", Approved: false, Approvable: false, UnapprovableCode: "not_plannable", UnapprovableMessage: "missing known object IDs"},
					"c-not-approvable": {CandidateID: "c-not-approvable", Approved: false, Approvable: false, UnapprovableCode: "out_of_scope", UnapprovableMessage: "target host out of scope"},
				},
			},
			Secrets: mask.NoSecrets{},
		})

		doc, _, err := c.Collect(t.Context(), CollectParams{
			Project:     proj,
			Generation:  1,
			GeneratedAt: time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC),
			GeneratedBy: "alice",
		})
		if err != nil {
			t.Fatalf("Collect() error = %v", err)
		}

		cov := doc.Coverage
		if cov.EndpointsTotal != 2 || cov.EndpointsWithHandler != 1 {
			t.Errorf("endpoints = %d/%d, want 1/2", cov.EndpointsWithHandler, cov.EndpointsTotal)
		}
		if !cov.WarningsTruncated {
			t.Errorf("WarningsTruncated = false, want true")
		}
		if len(cov.Warnings) != MaxCoverageWarnings {
			t.Errorf("len(Warnings) = %d, want %d", len(cov.Warnings), MaxCoverageWarnings)
		}
		if cov.Warnings[0].Code != "unsupported_route_pattern" || cov.Warnings[0].File == nil || *cov.Warnings[0].File != "routes.go" || cov.Warnings[0].Line == nil || *cov.Warnings[0].Line != 30 {
			t.Errorf("warning[0] = %+v", cov.Warnings[0])
		}
		if cov.Warnings[1].Code != "endpoint_without_handler" || cov.Warnings[1].EndpointID == nil || *cov.Warnings[1].EndpointID != "GET /reports" {
			t.Errorf("warning[1] = %+v", cov.Warnings[1])
		}
		totalWarnCount := 0
		for _, wc := range cov.WarningCounts {
			totalWarnCount += wc.Count
		}
		if totalWarnCount != 1001 {
			t.Errorf("sum(WarningCounts) = %d, want 1001", totalWarnCount)
		}

		byID := make(map[string]UnverifiedCandidate)
		for _, uv := range cov.UnverifiedCandidates {
			byID[uv.CandidateID] = uv
		}
		if uv := byID["c-not-approved"]; uv.Reason != UnverifiedNotApproved || uv.ReasonCode != nil {
			t.Errorf("c-not-approved = %+v", uv)
		}
		if uv := byID["c-not-plannable"]; uv.Reason != UnverifiedNotPlannable || uv.ReasonCode == nil || *uv.ReasonCode != "not_plannable" {
			t.Errorf("c-not-plannable = %+v", uv)
		}
		if uv := byID["c-not-approvable"]; uv.Reason != UnverifiedNotApprovable || uv.ReasonCode == nil || *uv.ReasonCode != "out_of_scope" {
			t.Errorf("c-not-approvable = %+v", uv)
		}
	})

	t.Run("zero_warnings_still_populates_coverage_section", func(t *testing.T) {
		t.Parallel()
		c := NewCollector(CollectorDeps{Secrets: mask.NoSecrets{}})
		doc, _, err := c.Collect(t.Context(), CollectParams{
			Project:     proj,
			Generation:  1,
			GeneratedAt: time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC),
			GeneratedBy: "alice",
		})
		if err != nil {
			t.Fatalf("Collect() error = %v", err)
		}
		if doc.Coverage.Warnings == nil || doc.Coverage.WarningCounts == nil || doc.Coverage.UnverifiedCandidates == nil {
			t.Errorf("coverage slices must be non-nil: %+v", doc.Coverage)
		}
		if doc.Coverage.WarningsTruncated {
			t.Errorf("WarningsTruncated = true, want false")
		}
	})
}

func TestCollectOverview(t *testing.T) {
	t.Parallel()

	proj := sampleProject(uuid.New())
	c := NewCollector(CollectorDeps{
		Secrets:       mask.NoSecrets{},
		EngineVersion: "1.2.3-test",
	})
	doc, _, err := c.Collect(t.Context(), CollectParams{
		Project:     proj,
		Generation:  1,
		GeneratedAt: time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC),
		GeneratedBy: "alice",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	if doc.EngineVersion != "1.2.3-test" {
		t.Errorf("EngineVersion = %q, want 1.2.3-test", doc.EngineVersion)
	}
	wantStart := proj.Transitions[3].At
	wantFinish := proj.Transitions[4].At
	if doc.Project.VerificationStartedAt == nil || !doc.Project.VerificationStartedAt.Time().Equal(wantStart.Time()) {
		t.Errorf("VerificationStartedAt = %v, want %v", doc.Project.VerificationStartedAt, wantStart)
	}
	if doc.Project.VerificationFinishedAt == nil || !doc.Project.VerificationFinishedAt.Time().Equal(wantFinish.Time()) {
		t.Errorf("VerificationFinishedAt = %v, want %v", doc.Project.VerificationFinishedAt, wantFinish)
	}
}

func TestCollectPlaceholders(t *testing.T) {
	t.Parallel()

	proj := sampleProject(uuid.New())
	secretVal := "tok-userA-secret-999"
	c := NewCollector(CollectorDeps{
		AuthContexts: fakeAuthInfoSource{
			items: []AuthContextInfoInput{
				{Name: "anonymous", Kind: "anonymous", Headers: nil},
				{Name: "userA", Kind: "bearer", Headers: []string{"Authorization"}},
			},
		},
		Secrets: staticSecretSource{secrets: []string{secretVal}},
	})

	doc, _, err := c.Collect(t.Context(), CollectParams{
		Project:     proj,
		Generation:  1,
		GeneratedAt: time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC),
		GeneratedBy: "alice",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}

	if len(doc.Placeholders) != 1 {
		t.Fatalf("len(Placeholders) = %d, want 1 (%+v)", len(doc.Placeholders), doc.Placeholders)
	}
	ph := doc.Placeholders[0]
	if ph.Placeholder != "{{auth:userA}}" || ph.AuthContext != "userA" || ph.Kind != "bearer" || len(ph.Headers) != 1 || ph.Headers[0] != "Authorization" {
		t.Errorf("placeholder = %+v", ph)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secretVal) {
		t.Errorf("secret value leaked into Document")
	}
}

func TestEvidenceUnavailableInDocument(t *testing.T) {
	t.Parallel()

	proj := sampleProject(uuid.New())
	c := NewCollector(CollectorDeps{
		Findings: fakeFindingsSource{
			items: []FindingInput{
				{
					CandidateID:       "cand-bad",
					Class:             "bola",
					EndpointID:        "GET /orders/{id}",
					Verdict:           VerdictVulnerable,
					EvidenceAvailable: false,
					EvidenceError:     EvidenceErrorDecryptionFailed,
				},
				{
					CandidateID:       "cand-good",
					Class:             "injection_sqli",
					EndpointID:        "GET /items",
					Verdict:           VerdictVulnerable,
					EvidenceAvailable: true,
					Exchanges: []ExchangeInput{
						{
							Seq:         1,
							AuthContext: "anonymous",
							Request:     &RawHTTPRequest{Method: "GET", URL: "https://api.example.com/items"},
							Response:    &RawHTTPResponse{Status: 200, Body: []byte("ok")},
						},
					},
				},
			},
		},
		Secrets: mask.NoSecrets{},
	})

	doc, _, err := c.Collect(t.Context(), CollectParams{
		Project:     proj,
		Generation:  1,
		GeneratedAt: time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC),
		GeneratedBy: "alice",
	})
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	if len(doc.Findings) != 2 {
		t.Fatalf("len(Findings) = %d, want 2", len(doc.Findings))
	}
	byID := map[string]Finding{}
	for _, f := range doc.Findings {
		byID[f.CandidateID] = f
	}
	if byID["cand-bad"].Evidence.Available || byID["cand-bad"].Evidence.Error == nil || *byID["cand-bad"].Evidence.Error != EvidenceErrorDecryptionFailed {
		t.Errorf("cand-bad evidence = %+v", byID["cand-bad"].Evidence)
	}
	if !byID["cand-good"].Evidence.Available || len(byID["cand-good"].Evidence.Exchanges) != 1 {
		t.Errorf("cand-good evidence = %+v", byID["cand-good"].Evidence)
	}
}
