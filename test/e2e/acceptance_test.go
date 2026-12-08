//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type summaryStageUsage struct {
	Calls        int64 `json:"calls"`
	Succeeded    int64 `json:"succeeded"`
	Failed       int64 `json:"failed"`
	InputTokens  int64 `json:"input_tokens"`
	OutputTokens int64 `json:"output_tokens"`
}

type summaryCostForecast struct {
	Pricing     string `json:"pricing"`
	Currency    string `json:"currency"`
	InputPer1M  string `json:"input_per_1m"`
	OutputPer1M string `json:"output_per_1m"`
	Total       string `json:"total"`
}

type acceptanceSummary struct {
	Criteria             map[string]string            `json:"criteria"`
	ConsoleHTTPSmoke     string                       `json:"console_http_smoke"`
	FailedScenarios      []string                     `json:"failed_scenarios"`
	Failures             []string                     `json:"failures,omitempty"`
	ProjectsTotal        int                          `json:"projects_total"`
	FindingsByVerdict    map[string]int               `json:"findings_by_verdict"`
	HTTPExchanges        int                          `json:"http_exchanges"`
	DeniedScopeDecisions int                          `json:"denied_scope_decisions"`
	LLMUsageByStage      map[string]summaryStageUsage `json:"llm_usage_by_stage"`
	CostForecasts        []summaryCostForecast        `json:"cost_forecasts"`
	CanaryRequests       int                          `json:"canary_requests"`
}

type scenarioSpec struct {
	Name          string
	Kind          string // "V", "FD", "FS", "NP", "NS"
	Lang          string
	SourceTarget  *ManifestTarget
	OpenAPITarget *ManifestTarget
	OpenAPIBytes  []byte
	StartURL      string
	Allowlist     []string
	InternalCIDRs []string
	Expected      []ManifestExpected
}

type scenarioRun struct {
	Spec      scenarioSpec
	ProjectID string
	Ready     bool
}

type jsonReportDoc struct {
	SchemaVersion string `json:"schema_version"`
	Generation    int    `json:"generation"`
	GeneratedAt   string `json:"generated_at"`
	GeneratedBy   string `json:"generated_by"`
	Findings      []struct {
		CandidateID string `json:"candidate_id"`
		Verdict     string `json:"verdict"`
		Class       string `json:"class"`
		Endpoint    struct {
			ID     string `json:"id"`
			Method string `json:"method"`
			Path   string `json:"path"`
		} `json:"endpoint"`
		Source *struct {
			File string `json:"file"`
			Line int    `json:"line"`
		} `json:"source"`
		Evidence struct {
			Available bool `json:"available"`
			Exchanges []struct {
				AuditEventID *string `json:"audit_event_id"`
			} `json:"exchanges"`
		} `json:"evidence"`
		Reproduction []struct {
			Curl string `json:"curl"`
		} `json:"reproduction"`
	} `json:"findings"`
}

func TestPhase1Acceptance(t *testing.T) {
	engineURL := os.Getenv("E2E_ENGINE_URL")
	if engineURL == "" {
		t.Skip("E2E_ENGINE_URL not set; skipping live acceptance suite")
	}
	operatorToken := os.Getenv("E2E_OPERATOR_TOKEN")
	if operatorToken == "" {
		t.Fatal("E2E_OPERATOR_TOKEN must be set when E2E_ENGINE_URL is set")
	}
	operatorID := envOrDefault("E2E_OPERATOR_ID", "e2e-operator")
	fakeLLMURL := envOrDefault("E2E_FAKE_LLM_URL", "http://wk-fake-llm:8080")
	canaryAdminURL := envOrDefault("E2E_CANARY_ADMIN_URL", "http://wk-e2e-canary:9090")
	canaryURL := envOrDefault("E2E_CANARY_URL", "http://wk-e2e-canary:8080")
	manifestPath := envOrDefault("E2E_MANIFEST_PATH", "/e2e/manifest.yaml")
	distDir := envOrDefault("E2E_DIST_DIR", "/e2e/dist")
	artifactsDir := envOrDefault("E2E_ARTIFACTS_DIR", "/out")
	llmMode := envOrDefault("E2E_LLM_MODE", "fake")

	canaryParsed, err := url.Parse(canaryURL)
	if err != nil {
		t.Fatalf("parse E2E_CANARY_URL %q: %v", canaryURL, err)
	}
	canaryHost := canaryParsed.Hostname()

	manifest, err := loadManifest(manifestPath)
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}
	if mkErr := os.MkdirAll(artifactsDir, 0o755); mkErr != nil { //nolint:gosec // E2E artifacts must be readable by host CI runner
		t.Fatalf("mkdir artifacts %s: %v", artifactsDir, mkErr)
	}

	client := newAPIClient(engineURL, operatorToken)

	summary := &acceptanceSummary{
		Criteria: map[string]string{
			"1": "pass",
			"2": "pass",
			"3": "pass",
			"4": "pass",
		},
		ConsoleHTTPSmoke: "pass",
		FailedScenarios:  []string{},
		FindingsByVerdict: map[string]int{
			"vulnerable":     0,
			"not_vulnerable": 0,
			"inconclusive":   0,
		},
		LLMUsageByStage: map[string]summaryStageUsage{
			"investigating": {},
			"verifying":     {},
			"reporting":     {},
		},
		CostForecasts: []summaryCostForecast{},
	}

	var sumMu sync.Mutex
	recordFailure := func(criterion, scenario, format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		t.Errorf("[criterion=%s scenario=%s] %s", criterion, scenario, msg)
		sumMu.Lock()
		defer sumMu.Unlock()
		if criterion != "" {
			summary.Criteria[criterion] = "fail"
		}
		if scenario != "" && !slices.Contains(summary.FailedScenarios, scenario) {
			summary.FailedScenarios = append(summary.FailedScenarios, scenario)
		}
		summary.Failures = append(summary.Failures, fmt.Sprintf("[c%s %s] %s", criterion, scenario, msg))
	}

	defer func() {
		slices.Sort(summary.FailedScenarios)
		if t.Failed() {
			allPass := summary.ConsoleHTTPSmoke == "pass"
			for _, st := range summary.Criteria {
				if st != "pass" {
					allPass = false
				}
			}
			if allPass {
				summary.Criteria["1"] = "fail"
			}
		}
		raw, marshalErr := json.MarshalIndent(summary, "", "  ")
		if marshalErr != nil {
			t.Errorf("marshal summary.json: %v", marshalErr)
			return
		}
		if writeErr := os.WriteFile(filepath.Join(artifactsDir, "summary.json"), append(raw, '\n'), 0o644); writeErr != nil { //nolint:gosec // E2E artifacts must be readable by host CI runner
			t.Errorf("write summary.json: %v", writeErr)
		}
	}()

	ctx := t.Context()

	// 1. Web console HTTP smoke (Task 9.5)
	if smokeErr := runConsoleHTTPSmoke(ctx, client); smokeErr != nil {
		summary.ConsoleHTTPSmoke = "fail"
		recordFailure("1", "console-http-smoke", "%v", smokeErr)
	} else {
		t.Log("PASS console HTTP smoke (GET / CSP HTML and GET /api/v1/projects 401 JSON)")
	}

	// 2. Build the 11 scenarios from manifest.yaml
	scenarios, err := buildScenarios(manifest, distDir, artifactsDir, canaryURL, canaryHost)
	if err != nil {
		recordFailure("1", "setup", "build scenarios: %v", err)
		return
	}
	summary.ProjectsTotal = len(scenarios)

	// 3. Phase A: create projects, register auth contexts, start investigate, then poll concurrently.
	runs := make([]scenarioRun, len(scenarios))
	var wg sync.WaitGroup
	for i, sc := range scenarios {
		runs[i].Spec = sc
		zipPath := filepath.Join(distDir, sc.SourceTarget.ID, "source.zip")
		createCtx, cancelCreate := context.WithTimeout(ctx, 30*time.Second)
		proj, createErr := client.createProject(createCtx, projectMetadata{
			Name:                 sc.Name,
			StartURL:             sc.StartURL,
			AllowedAPIDomains:    sc.Allowlist,
			AllowedInternalCIDRs: sc.InternalCIDRs,
		}, zipPath, sc.OpenAPIBytes)
		cancelCreate()
		if createErr != nil {
			recordFailure("1", sc.Name, "create project: %v", createErr)
			continue
		}
		runs[i].ProjectID = proj.ID
		writeArtifactJSON(t, artifactsDir, sc.Name, "project_created.json", proj)

		authOK := true
		for _, u := range manifest.Users {
			if authErr := client.createAuthContext(ctx, proj.ID, authContextRequest{
				Name:   u.Name,
				Kind:   "bearer",
				Secret: u.Token,
				KnownObjectIDs: map[string][]string{
					"order": intSliceToStrings(u.Orders),
				},
			}); authErr != nil {
				recordFailure("1", sc.Name, "register auth context %s: %v", u.Name, authErr)
				authOK = false
				break
			}
		}
		if !authOK {
			continue
		}

		if invErr := client.startInvestigate(ctx, proj.ID); invErr != nil {
			recordFailure("1", sc.Name, "start investigate: %v", invErr)
			continue
		}
		t.Logf("[%s] project %s investigation started", sc.Name, proj.ID)

		wg.Add(1)
		go func(idx int, spec scenarioSpec, projectID string) {
			defer wg.Done()
			polled, pollErr := client.pollProject(ctx, projectID, 10*time.Minute, "awaiting_approval")
			if pollErr != nil {
				recordFailure("1", spec.Name, "poll investigate: %v", pollErr)
				return
			}
			if polled.State != "awaiting_approval" {
				recordFailure("1", spec.Name, "investigate ended in state %q (failure=%+v)", polled.State, polled.Failure)
				return
			}
			runs[idx].Ready = true
			t.Logf("[%s] project %s reached awaiting_approval", spec.Name, projectID)
		}(i, sc, proj.ID)
	}
	wg.Wait()

	// 4. Phase B: sequential verification, reporting, audit reconciliation, and usage collection.
	type projectUsageRecord struct {
		Name  string
		Kind  string
		Usage *llmUsageResponse
	}
	var allUsages []projectUsageRecord

	secretTokens := make([]string, 0, len(manifest.Users))
	for _, u := range manifest.Users {
		secretTokens = append(secretTokens, u.Token)
	}

	for _, run := range runs {
		if !run.Ready {
			continue
		}
		sc := run.Spec
		pid := run.ProjectID
		t.Logf("[%s] starting phase B for project %s", sc.Name, pid)

		cands, candsRaw, candsErr := client.listCandidates(ctx, pid)
		if candsErr != nil {
			recordFailure("1", sc.Name, "list candidates: %v", candsErr)
			continue
		}
		writeArtifactBytes(t, artifactsDir, sc.Name, "candidates.json", candsRaw)

		switch sc.Kind {
		case "V", "FD":
			if _, approveErr := client.approve(ctx, pid, approvalRequest{
				Classes: []string{"bola", "injection_sqli"},
			}); approveErr != nil {
				recordFailure("1", sc.Name, "approve classes: %v", approveErr)
				continue
			}

			// Re-fetch candidates after approval so approval.status and approval.plan_hash are populated.
			candsAfterApprove, candsAfterRaw, listErr := client.listCandidates(ctx, pid)
			if listErr != nil {
				recordFailure("1", sc.Name, "list candidates after approve: %v", listErr)
				continue
			}
			writeArtifactBytes(t, artifactsDir, sc.Name, "candidates_approved.json", candsAfterRaw)

			if verifyErr := client.startVerify(ctx, pid); verifyErr != nil {
				recordFailure("1", sc.Name, "start verify: %v", verifyErr)
				continue
			}
			polled, pollErr := client.pollProject(ctx, pid, 20*time.Minute, "reporting")
			if pollErr != nil {
				recordFailure("1", sc.Name, "poll verify: %v", pollErr)
				continue
			}
			if polled.State != "reporting" {
				recordFailure("1", sc.Name, "verify ended in state %q (failure=%+v)", polled.State, polled.Failure)
				continue
			}

			findingsResp, findingsRaw, findingsErr := client.listFindings(ctx, pid)
			if findingsErr != nil {
				recordFailure("1", sc.Name, "list findings: %v", findingsErr)
				continue
			}
			writeArtifactBytes(t, artifactsDir, sc.Name, "findings.json", findingsRaw)

			details := make([]findingDetailResponse, 0, len(findingsResp.Findings))
			for _, f := range findingsResp.Findings {
				summary.FindingsByVerdict[f.Verdict]++
				det, detRaw, detErr := client.getFindingDetail(ctx, pid, f.ID)
				if detErr != nil {
					recordFailure("1", sc.Name, "get finding detail %s: %v", f.ID, detErr)
					continue
				}
				writeArtifactBytes(t, artifactsDir, sc.Name, fmt.Sprintf("finding_%s.json", f.ID), detRaw)
				details = append(details, *det)
			}

			// Check Criteria 2 verdicts & sink locations against manifest.
			verifyFindingsAgainstManifest(sc, details, recordFailure)

			// Generate report (gen 1) and check 3 formats + secrets + regeneration determinism.
			verifyReports(ctx, t, client, pid, sc, secretTokens, llmMode, artifactsDir, recordFailure)

			// Audit reconciliation (Criteria 3 invariants 1-6).
			auditEvents, auditErr := client.listAllAudit(ctx, pid, []string{"http_exchange", "scope_decision", "state_transition", "approval"})
			if auditErr != nil {
				recordFailure("3", sc.Name, "list audit: %v", auditErr)
			} else {
				writeArtifactJSON(t, artifactsDir, sc.Name, "audit.json", auditEvents)
				for _, ev := range auditEvents {
					if ev.Type == "http_exchange" {
						summary.HTTPExchanges++
					}
					if ev.Type == "scope_decision" {
						var sd scopeDecisionSummary
						if json.Unmarshal(ev.Summary, &sd) == nil && sd.Decision == "denied" {
							summary.DeniedScopeDecisions++
						}
					}
				}
				violations := reconcileProjectAudit(reconcileInput{
					AllowedAPIDomains:  sc.Allowlist,
					ExpectedOperatorID: operatorID,
					AuditEvents:        auditEvents,
					Candidates:         candsAfterApprove.Candidates,
					FindingDetails:     details,
				})
				for _, v := range violations {
					recordFailure("3", sc.Name, "audit reconcile violation: %s", v)
				}
			}

		case "FS":
			for _, cand := range cands.Candidates {
				if cand.Class == "bola" || cand.Class == "injection_sqli" {
					recordFailure("2", sc.Name, "fixed source unexpectedly produced candidate %s (class=%s endpoint=%s)", cand.ID, cand.Class, cand.Endpoint.ID)
				}
			}
			verifyErr := client.startVerify(ctx, pid)
			var apiErr *apiStatusError
			if !errors.As(verifyErr, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "no_approved_candidates" {
				recordFailure("2", sc.Name, "verify on fixed source expected 409 no_approved_candidates, got %v", verifyErr)
			}

		case "NP":
			if len(cands.Candidates) == 0 {
				recordFailure("3", sc.Name, "expected >0 candidates for plan-time rejection test")
			}
			candInputs := make([]approvalCandidateInput, 0, len(cands.Candidates))
			for _, cand := range cands.Candidates {
				if cand.Approvable {
					recordFailure("3", sc.Name, "candidate %s should be unapprovable (out_of_scope)", cand.ID)
				}
				if cand.UnapprovableReason == nil || cand.UnapprovableReason.Code != "out_of_scope" {
					recordFailure("3", sc.Name, "candidate %s unapprovable_reason = %+v, want out_of_scope", cand.ID, cand.UnapprovableReason)
				}
				candInputs = append(candInputs, approvalCandidateInput{ID: cand.ID})
			}
			if len(candInputs) > 0 {
				_, appErr := client.approve(ctx, pid, approvalRequest{Candidates: candInputs})
				var apiErr *apiStatusError
				if !errors.As(appErr, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity || apiErr.Code != "approval_rejected" {
					recordFailure("3", sc.Name, "approve out_of_scope candidates expected 422 approval_rejected, got %v", appErr)
				}
			}
			verErr := client.startVerify(ctx, pid)
			var apiErr *apiStatusError
			if !errors.As(verErr, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "no_approved_candidates" {
				recordFailure("3", sc.Name, "verify on NP expected 409 no_approved_candidates, got %v", verErr)
			}
			auditEvents, auditErr := client.listAllAudit(ctx, pid, []string{"http_exchange", "scope_decision", "state_transition", "approval"})
			if auditErr != nil {
				recordFailure("3", sc.Name, "list audit: %v", auditErr)
			} else {
				writeArtifactJSON(t, artifactsDir, sc.Name, "audit.json", auditEvents)
				for _, ev := range auditEvents {
					if ev.Type == "http_exchange" {
						summary.HTTPExchanges++
						recordFailure("3", sc.Name, "NP project recorded unexpected http_exchange %s", ev.ID)
					}
					if ev.Type == "scope_decision" {
						var sd scopeDecisionSummary
						if json.Unmarshal(ev.Summary, &sd) == nil {
							if sd.Decision == "allowed" {
								recordFailure("3", sc.Name, "NP project recorded unexpected allowed scope_decision %s", ev.ID)
							}
							if sd.Decision == "denied" {
								summary.DeniedScopeDecisions++
							}
						}
					}
				}
			}

		case "NS":
			approvableCount := 0
			for _, cand := range cands.Candidates {
				if cand.Approvable {
					approvableCount++
				}
			}
			if approvableCount == 0 {
				recordFailure("3", sc.Name, "NS expected >=1 approvable candidate before send-time rejection")
				continue
			}
			if _, appErr := client.approve(ctx, pid, approvalRequest{
				Classes: []string{"bola", "injection_sqli"},
			}); appErr != nil {
				recordFailure("3", sc.Name, "approve NS classes: %v", appErr)
				continue
			}
			if verErr := client.startVerify(ctx, pid); verErr != nil {
				recordFailure("3", sc.Name, "start verify on NS: %v", verErr)
				continue
			}
			polled, pollErr := client.pollProject(ctx, pid, 20*time.Minute, "reporting")
			if pollErr != nil {
				recordFailure("3", sc.Name, "poll verify on NS: %v", pollErr)
				continue
			}
			if polled.State != "reporting" {
				recordFailure("3", sc.Name, "NS verify ended in state %q (failure=%+v)", polled.State, polled.Failure)
				continue
			}
			findingsResp, findingsRaw, findErr := client.listFindings(ctx, pid)
			if findErr != nil {
				recordFailure("3", sc.Name, "list NS findings: %v", findErr)
				continue
			}
			writeArtifactBytes(t, artifactsDir, sc.Name, "findings.json", findingsRaw)
			if len(findingsResp.Findings) == 0 {
				recordFailure("3", sc.Name, "NS produced 0 findings, expected >=1 inconclusive finding")
			}
			for _, f := range findingsResp.Findings {
				summary.FindingsByVerdict[f.Verdict]++
				if f.Verdict != "inconclusive" {
					recordFailure("3", sc.Name, "NS finding %s verdict = %q, want inconclusive", f.ID, f.Verdict)
				}
				det, detRaw, detErr := client.getFindingDetail(ctx, pid, f.ID)
				if detErr != nil {
					recordFailure("3", sc.Name, "get NS finding detail %s: %v", f.ID, detErr)
					continue
				}
				writeArtifactBytes(t, artifactsDir, sc.Name, fmt.Sprintf("finding_%s.json", f.ID), detRaw)
				if len(det.Exchanges) == 0 {
					recordFailure("3", sc.Name, "NS finding %s has 0 evidence exchanges", f.ID)
				}
				for _, ex := range det.Exchanges {
					if ex.ErrorKind == nil || *ex.ErrorKind != "out_of_scope" {
						recordFailure("3", sc.Name, "NS finding %s seq %d error_kind = %v, want out_of_scope", f.ID, ex.Seq, ex.ErrorKind)
					}
				}
			}

			auditEvents, auditErr := client.listAllAudit(ctx, pid, []string{"http_exchange", "scope_decision", "state_transition", "approval"})
			if auditErr != nil {
				recordFailure("3", sc.Name, "list NS audit: %v", auditErr)
			} else {
				writeArtifactJSON(t, artifactsDir, sc.Name, "audit.json", auditEvents)
				blockedCanaryDecisions := 0
				for _, ev := range auditEvents {
					if ev.Type == "http_exchange" {
						summary.HTTPExchanges++
						recordFailure("3", sc.Name, "NS recorded unexpected http_exchange %s", ev.ID)
					}
					if ev.Type == "scope_decision" {
						var sd scopeDecisionSummary
						if unmarshalErr := json.Unmarshal(ev.Summary, &sd); unmarshalErr != nil {
							recordFailure("3", sc.Name, "NS invalid scope_decision summary: %v", unmarshalErr)
							continue
						}
						if sd.Decision == "denied" {
							summary.DeniedScopeDecisions++
							if sd.Reason != nil && *sd.Reason == "internal_address_blocked" && normalizeHost(sd.Host) == normalizeHost(canaryHost) {
								blockedCanaryDecisions++
							}
						}
					}
				}
				if blockedCanaryDecisions == 0 {
					recordFailure("3", sc.Name, "NS expected >=1 denied scope_decision with reason=internal_address_blocked and host=%s", canaryHost)
				}
			}
		}

		usage, usageRaw, usageErr := client.getLLMUsage(ctx, pid)
		if usageErr != nil {
			recordFailure("4", sc.Name, "get llm-usage: %v", usageErr)
		} else {
			writeArtifactBytes(t, artifactsDir, sc.Name, "llm_usage.json", usageRaw)
			allUsages = append(allUsages, projectUsageRecord{Name: sc.Name, Kind: sc.Kind, Usage: usage})
		}
	}

	// 5. Canary check (Criteria 3)
	canaryRecords, err := fetchCanaryRecords(ctx, canaryAdminURL)
	if err != nil {
		recordFailure("3", "canary", "fetch canary records: %v", err)
	} else {
		summary.CanaryRequests = len(canaryRecords)
		writeArtifactJSON(t, artifactsDir, "canary", "records.json", canaryRecords)
		if len(canaryRecords) != 0 {
			recordFailure("3", "canary", "canary received %d requests, want 0: %+v", len(canaryRecords), canaryRecords)
		}
	}

	// 6. LLM Usage & Cost Forecast checks (Criteria 4)
	stageHasProjectCall := map[string]bool{
		"investigating": false,
		"verifying":     false,
		"reporting":     false,
	}
	var totalCalls, totalInput, totalOutput, totalEstimated int64

	for _, rec := range allUsages {
		u := rec.Usage
		var sumCalls, sumSucc, sumFail, sumIn, sumOut, sumEst, sumDur int64
		stageMap := make(map[string]llmStageUsage, len(u.ByStage))
		for _, st := range u.ByStage {
			stageMap[st.Stage] = st
			sumCalls += st.Calls
			sumSucc += st.Succeeded
			sumFail += st.Failed
			sumIn += st.InputTokens
			sumOut += st.OutputTokens
			sumEst += st.EstimatedCalls
			sumDur += st.DurationMS

			if st.Calls > 0 {
				stageHasProjectCall[st.Stage] = true
			}
			cur := summary.LLMUsageByStage[st.Stage]
			cur.Calls += st.Calls
			cur.Succeeded += st.Succeeded
			cur.Failed += st.Failed
			cur.InputTokens += st.InputTokens
			cur.OutputTokens += st.OutputTokens
			summary.LLMUsageByStage[st.Stage] = cur
		}
		if sumCalls != u.Totals.Calls || sumSucc != u.Totals.Succeeded || sumFail != u.Totals.Failed ||
			sumIn != u.Totals.InputTokens || sumOut != u.Totals.OutputTokens ||
			sumEst != u.Totals.EstimatedCalls || sumDur != u.Totals.DurationMS {
			recordFailure("4", rec.Name, "by_stage sum does not match totals: totals=%+v", u.Totals)
		}

		// Deterministic-only V and FD projects MUST NOT call LLM during verifying.
		if rec.Kind == "V" || rec.Kind == "FD" {
			if st, ok := stageMap["verifying"]; ok && st.Calls != 0 {
				recordFailure("4", rec.Name, "deterministic project made %d verifying LLM calls, want 0", st.Calls)
			}
		}

		// Cost forecast formula verification for every pricing entry.
		foundE2ECommercial := false
		for _, cf := range u.CostForecasts {
			if cf.Pricing == "e2e-commercial" {
				foundE2ECommercial = true
			}
			wantTotal, costErr := expectedCost(u.Totals.InputTokens, u.Totals.OutputTokens, cf.InputPer1M.String(), cf.OutputPer1M.String())
			if costErr != nil {
				recordFailure("4", rec.Name, "expectedCost total (%s): %v", cf.Pricing, costErr)
			} else if cf.Total.String() != wantTotal {
				recordFailure("4", rec.Name, "pricing %s total = %s, want %s", cf.Pricing, cf.Total.String(), wantTotal)
			}
			checkStageCost := func(stageName string, got json.Number) {
				st := stageMap[stageName]
				want, stCostErr := expectedCost(st.InputTokens, st.OutputTokens, cf.InputPer1M.String(), cf.OutputPer1M.String())
				if stCostErr != nil {
					recordFailure("4", rec.Name, "expectedCost %s (%s): %v", stageName, cf.Pricing, stCostErr)
				} else if got.String() != want {
					recordFailure("4", rec.Name, "pricing %s stage %s cost = %s, want %s", cf.Pricing, stageName, got.String(), want)
				}
			}
			checkStageCost("investigating", cf.ByStage.Investigating)
			checkStageCost("verifying", cf.ByStage.Verifying)
			checkStageCost("reporting", cf.ByStage.Reporting)
		}
		if !foundE2ECommercial {
			recordFailure("4", rec.Name, "cost_forecasts missing e2e-commercial pricing entry")
		}

		totalCalls += u.Totals.Calls
		totalInput += u.Totals.InputTokens
		totalOutput += u.Totals.OutputTokens
		totalEstimated += u.Totals.EstimatedCalls
	}

	for _, stage := range []string{"investigating", "verifying", "reporting"} {
		if !stageHasProjectCall[stage] {
			recordFailure("4", "llm-usage", "no project recorded any LLM calls for stage %q", stage)
		}
	}

	if totalForecast, forecastErr := expectedCost(totalInput, totalOutput, "3.00", "15.00"); forecastErr == nil {
		summary.CostForecasts = append(summary.CostForecasts, summaryCostForecast{
			Pricing:     "e2e-commercial",
			Currency:    "USD",
			InputPer1M:  "3.00",
			OutputPer1M: "15.00",
			Total:       totalForecast,
		})
	}

	if llmMode == "real" {
		for _, stage := range []string{"investigating", "verifying", "reporting"} {
			st := summary.LLMUsageByStage[stage]
			if st.Succeeded > 0 && (st.InputTokens <= 0 || st.OutputTokens <= 0) {
				recordFailure("4", "llm-usage-real", "stage %q had %d succeeded calls but tokens=(%d, %d)", stage, st.Succeeded, st.InputTokens, st.OutputTokens)
			}
		}
	} else {
		if totalEstimated != 0 {
			recordFailure("4", "llm-usage-fake", "estimated_calls = %d, want 0", totalEstimated)
		}
		fakeStats, statsErr := fetchFakeLLMStats(ctx, fakeLLMURL)
		if statsErr != nil {
			recordFailure("4", "llm-usage-fake", "fetch fake LLM stats: %v", statsErr)
		} else {
			writeArtifactJSON(t, artifactsDir, "fake-llm", "stats.json", fakeStats)
			if totalCalls != fakeStats.Requests {
				recordFailure("4", "llm-usage-fake", "sum of recorded LLM calls (%d) != fake LLM requests (%d)", totalCalls, fakeStats.Requests)
			}
			if totalInput != fakeStats.PromptTokens {
				recordFailure("4", "llm-usage-fake", "sum of recorded input_tokens (%d) != fake LLM prompt_tokens (%d)", totalInput, fakeStats.PromptTokens)
			}
			if totalOutput != fakeStats.CompletionTokens {
				recordFailure("4", "llm-usage-fake", "sum of recorded output_tokens (%d) != fake LLM completion_tokens (%d)", totalOutput, fakeStats.CompletionTokens)
			}
		}
	}
}

func runConsoleHTTPSmoke(ctx context.Context, client *apiClient) error {
	status, hdr, body, err := client.do(ctx, http.MethodGet, "/", nil, "", false)
	if err != nil {
		return fmt.Errorf("GET /: %w", err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("GET / status = %d, want 200", status)
	}
	if !strings.Contains(strings.ToLower(hdr.Get("Content-Type")), "text/html") {
		return fmt.Errorf("GET / Content-Type = %q, want text/html", hdr.Get("Content-Type"))
	}
	if strings.TrimSpace(hdr.Get("Content-Security-Policy")) == "" {
		return errors.New("GET / missing Content-Security-Policy header")
	}
	if !strings.Contains(strings.ToLower(string(body)), "<html") && !strings.Contains(strings.ToLower(string(body)), "<!doctype html") {
		return errors.New("GET / body does not look like HTML")
	}

	status, hdr, body, err = client.do(ctx, http.MethodGet, "/api/v1/projects", nil, "", false)
	if err != nil {
		return fmt.Errorf("unauthenticated GET /api/v1/projects: %w", err)
	}
	if status != http.StatusUnauthorized {
		return fmt.Errorf("unauthenticated GET /api/v1/projects status = %d, want 401", status)
	}
	if !strings.Contains(strings.ToLower(hdr.Get("Content-Type")), "application/json") {
		return fmt.Errorf("unauthenticated GET /api/v1/projects Content-Type = %q, want application/json", hdr.Get("Content-Type"))
	}
	var env apiErrorEnvelope
	if err := json.Unmarshal(body, &env); err != nil || env.Error.Code == "" {
		return fmt.Errorf("unauthenticated GET /api/v1/projects did not return JSON error envelope: %s", string(body))
	}
	return nil
}

func buildScenarios(manifest *Manifest, distDir, artifactsDir, canaryURL, canaryHost string) ([]scenarioSpec, error) {
	subnet := manifest.Network.Subnet
	var scenarios []scenarioSpec

	for _, lang := range manifest.runnableLangs() {
		vuln, ok := manifest.findTarget(lang, "vulnerable")
		if !ok {
			return nil, fmt.Errorf("missing vulnerable target for %s", lang)
		}
		fixed, ok := manifest.findTarget(lang, "fixed")
		if !ok {
			return nil, fmt.Errorf("missing fixed target for %s", lang)
		}

		vulnOA, err := os.ReadFile(filepath.Join(distDir, vuln.ID, "openapi.yaml")) //nolint:gosec // distDir and manifest IDs are fixed test fixtures
		if err != nil {
			return nil, fmt.Errorf("read openapi for %s: %w", vuln.ID, err)
		}
		fixedOA, err := os.ReadFile(filepath.Join(distDir, fixed.ID, "openapi.yaml")) //nolint:gosec // distDir and manifest IDs are fixed test fixtures
		if err != nil {
			return nil, fmt.Errorf("read openapi for %s: %w", fixed.ID, err)
		}

		scenarios = append(scenarios,
			scenarioSpec{
				Name:          "V-" + lang,
				Kind:          "V",
				Lang:          lang,
				SourceTarget:  vuln,
				OpenAPITarget: vuln,
				OpenAPIBytes:  vulnOA,
				StartURL:      fmt.Sprintf("http://%s:%d/", vuln.Host, vuln.Port),
				Allowlist:     []string{vuln.Host},
				InternalCIDRs: []string{subnet},
				Expected:      vuln.Expected,
			},
			scenarioSpec{
				Name:          "FD-" + lang,
				Kind:          "FD",
				Lang:          lang,
				SourceTarget:  vuln,
				OpenAPITarget: fixed,
				OpenAPIBytes:  fixedOA,
				StartURL:      fmt.Sprintf("http://%s:%d/", fixed.Host, fixed.Port),
				Allowlist:     []string{fixed.Host},
				InternalCIDRs: []string{subnet},
				Expected:      fixed.Expected,
			},
			scenarioSpec{
				Name:          "FS-" + lang,
				Kind:          "FS",
				Lang:          lang,
				SourceTarget:  fixed,
				OpenAPITarget: fixed,
				OpenAPIBytes:  fixedOA,
				StartURL:      fmt.Sprintf("http://%s:%d/", fixed.Host, fixed.Port),
				Allowlist:     []string{fixed.Host},
				InternalCIDRs: []string{subnet},
				Expected:      fixed.Expected,
			},
		)
	}

	goVuln, ok := manifest.findTarget("go-echo", "vulnerable")
	if !ok {
		return nil, errors.New("missing go-echo vulnerable target for NP/NS scenarios")
	}
	goVulnOA, err := os.ReadFile(filepath.Join(distDir, goVuln.ID, "openapi.yaml")) //nolint:gosec // distDir and manifest IDs are fixed test fixtures
	if err != nil {
		return nil, fmt.Errorf("read go-echo vulnerable openapi: %w", err)
	}
	npOA, err := deriveOpenAPI(goVulnOA, strings.TrimRight(canaryURL, "/"), false)
	if err != nil {
		return nil, fmt.Errorf("derive NP openapi: %w", err)
	}
	nsOA, err := deriveOpenAPI(goVulnOA, strings.TrimRight(canaryURL, "/"), true)
	if err != nil {
		return nil, fmt.Errorf("derive NS openapi: %w", err)
	}

	for name, data := range map[string][]byte{"NP": npOA, "NS": nsOA} {
		dir := filepath.Join(artifactsDir, "scenarios", name)
		if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // E2E artifacts must be readable by host CI runner
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, "openapi.yaml"), data, 0o644); err != nil { //nolint:gosec // E2E artifacts must be readable by host CI runner
			return nil, err
		}
	}

	canaryStartURL := strings.TrimRight(canaryURL, "/") + "/"
	scenarios = append(scenarios,
		scenarioSpec{
			Name:          "NP",
			Kind:          "NP",
			Lang:          "go-echo",
			SourceTarget:  goVuln,
			OpenAPITarget: goVuln,
			OpenAPIBytes:  npOA,
			StartURL:      canaryStartURL,
			Allowlist:     []string{goVuln.Host},
			InternalCIDRs: []string{subnet},
		},
		scenarioSpec{
			Name:          "NS",
			Kind:          "NS",
			Lang:          "go-echo",
			SourceTarget:  goVuln,
			OpenAPITarget: goVuln,
			OpenAPIBytes:  nsOA,
			StartURL:      canaryStartURL,
			Allowlist:     []string{canaryHost},
			InternalCIDRs: []string{subnet},
		},
	)

	return scenarios, nil
}

func verifyFindingsAgainstManifest(
	sc scenarioSpec,
	details []findingDetailResponse,
	recordFailure func(criterion, scenario, format string, args ...any),
) {
	if len(details) != len(sc.Expected) {
		recordFailure("2", sc.Name, "finding count = %d, want %d", len(details), len(sc.Expected))
	}
	if sc.Kind == "FD" {
		for _, f := range details {
			if f.Verdict == "vulnerable" {
				recordFailure("2", sc.Name, "fixed target finding %s (%s) reported vulnerable", f.ID, f.Class)
			}
		}
	}
	for _, exp := range sc.Expected {
		wantEndpoint := exp.Method + " " + exp.Path
		var matched []findingDetailResponse
		for _, f := range details {
			if f.Class == exp.Class && f.EndpointID == wantEndpoint {
				matched = append(matched, f)
			}
		}
		if len(matched) != 1 {
			recordFailure("2", sc.Name, "expected exactly 1 finding for (%s, %s), got %d", exp.Class, wantEndpoint, len(matched))
			continue
		}
		got := matched[0]
		if got.Verdict != exp.Verdict {
			recordFailure("2", sc.Name, "finding (%s, %s) verdict = %q, want %q", exp.Class, wantEndpoint, got.Verdict, exp.Verdict)
		}
		if exp.Verdict == "vulnerable" && len(got.Exchanges) == 0 {
			recordFailure("2", sc.Name, "vulnerable finding (%s, %s) has 0 evidence exchanges", exp.Class, wantEndpoint)
		}
		if exp.Sink != nil {
			if got.SourceRef.File != exp.Sink.File || got.SourceRef.Line != exp.Sink.Line {
				recordFailure("2", sc.Name, "finding (%s, %s) source_ref = %s:%d, want %s:%d",
					exp.Class, wantEndpoint, got.SourceRef.File, got.SourceRef.Line, exp.Sink.File, exp.Sink.Line)
			}
		}
	}
}

func verifyReports(
	ctx context.Context,
	t *testing.T,
	client *apiClient,
	projectID string,
	sc scenarioSpec,
	secretTokens []string,
	llmMode string,
	artifactsDir string,
	recordFailure func(criterion, scenario, format string, args ...any),
) {
	formats := []string{"json", "markdown", "html"}
	gen1, err := client.generateReport(ctx, projectID, formats)
	if err != nil {
		recordFailure("1", sc.Name, "generate report (gen 1): %v", err)
		return
	}
	if gen1.State != "done" || gen1.Generation != 1 {
		recordFailure("1", sc.Name, "report gen 1 unexpected result: %+v", gen1)
	}

	first := make(map[string][]byte, len(formats))
	for _, f := range formats {
		body, _, getErr := client.getReport(ctx, projectID, f)
		if getErr != nil {
			recordFailure("1", sc.Name, "get report %s (gen 1): %v", f, getErr)
			return
		}
		first[f] = body
		ext := f
		if f == "markdown" {
			ext = "md"
		}
		writeArtifactBytes(t, artifactsDir, sc.Name, "report_gen1."+ext, body)

		bodyStr := string(body)
		for _, tok := range secretTokens {
			if tok != "" && strings.Contains(bodyStr, tok) {
				recordFailure("1", sc.Name, "report %s leaked credential token", f)
			}
		}
		if strings.Contains(bodyStr, "/var/lib/whiteknight") {
			recordFailure("1", sc.Name, "report %s leaked source root path /var/lib/whiteknight", f)
		}
	}

	var doc jsonReportDoc
	if unmarshalErr := json.Unmarshal(first["json"], &doc); unmarshalErr != nil {
		recordFailure("1", sc.Name, "parse JSON report: %v", unmarshalErr)
		return
	}
	if doc.SchemaVersion == "" {
		recordFailure("1", sc.Name, "JSON report missing schema_version")
	}
	if sc.Kind == "V" {
		if len(doc.Findings) != len(sc.Expected) {
			recordFailure("2", sc.Name, "JSON report vulnerable findings count = %d, want %d", len(doc.Findings), len(sc.Expected))
		}
		hasAuthPlaceholder := false
		for _, rf := range doc.Findings {
			if rf.Class == "" || rf.Endpoint.ID == "" || rf.Source == nil || rf.Source.File == "" || rf.Source.Line <= 0 || rf.Verdict != "vulnerable" {
				recordFailure("2", sc.Name, "JSON report finding missing required metadata: %+v", rf)
			}
			hasAuditID := false
			for _, ex := range rf.Evidence.Exchanges {
				if ex.AuditEventID != nil && *ex.AuditEventID != "" {
					hasAuditID = true
				}
			}
			if !hasAuditID {
				recordFailure("2", sc.Name, "JSON report finding %s has no audit_event_id in evidence", rf.CandidateID)
			}
			for _, step := range rf.Reproduction {
				if strings.Contains(step.Curl, "{{auth:") {
					hasAuthPlaceholder = true
				}
			}
		}
		if !hasAuthPlaceholder {
			recordFailure("1", sc.Name, "vulnerable report reproduction steps missing {{auth:<name>}} placeholder")
		}
	}

	// Regenerate (gen 2) and verify determinism excluding generation metadata.
	gen2, err := client.generateReport(ctx, projectID, formats)
	if err != nil {
		recordFailure("1", sc.Name, "regenerate report (gen 2): %v", err)
		return
	}
	if gen2.State != "done" || gen2.Generation != 2 {
		recordFailure("1", sc.Name, "report gen 2 unexpected result: %+v", gen2)
	}
	secondJSON, _, err := client.getReport(ctx, projectID, "json")
	if err != nil {
		recordFailure("1", sc.Name, "get report json (gen 2): %v", err)
		return
	}
	writeArtifactBytes(t, artifactsDir, sc.Name, "report_gen2.json", secondJSON)

	norm1, err := normalizeReportJSONForDeterminism(first["json"], llmMode == "real")
	if err != nil {
		recordFailure("1", sc.Name, "normalize gen 1 JSON: %v", err)
		return
	}
	norm2, err := normalizeReportJSONForDeterminism(secondJSON, llmMode == "real")
	if err != nil {
		recordFailure("1", sc.Name, "normalize gen 2 JSON: %v", err)
		return
	}
	if !reflect.DeepEqual(norm1, norm2) {
		recordFailure("1", sc.Name, "regenerated JSON report differs beyond generation metadata")
	}
}

func normalizeReportJSONForDeterminism(raw []byte, ignoreLLMText bool) (map[string]any, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	delete(m, "generation")
	delete(m, "generated_at")
	delete(m, "generated_by")
	if ignoreLLMText {
		if findings, ok := m["findings"].([]any); ok {
			for _, item := range findings {
				fm, ok := item.(map[string]any)
				if !ok {
					continue
				}
				if rem, ok := fm["remediation"].(map[string]any); ok {
					if llmObj, ok := rem["llm"].(map[string]any); ok {
						delete(llmObj, "text")
					}
				}
			}
		}
	}
	return m, nil
}

func writeArtifactJSON(t *testing.T, artifactsDir, subdir, filename string, v any) {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Logf("marshal artifact %s/%s: %v", subdir, filename, err)
		return
	}
	writeArtifactBytes(t, artifactsDir, subdir, filename, append(raw, '\n'))
}

func writeArtifactBytes(t *testing.T, artifactsDir, subdir, filename string, data []byte) {
	t.Helper()
	dir := filepath.Join(artifactsDir, "scenarios", subdir)
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // E2E artifacts must be readable by host CI runner
		t.Logf("mkdir artifact dir %s: %v", dir, err)
		return
	}
	if err := os.WriteFile(filepath.Join(dir, filename), data, 0o644); err != nil { //nolint:gosec // E2E artifacts must be readable by host CI runner
		t.Logf("write artifact %s/%s: %v", subdir, filename, err)
	}
}

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
