package report

import (
	"cmp"
	"context"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/project"
)

const (
	verificationNoteDisclaimer = "この注記は動的検証時に LLM により生成された参考情報であり、脆弱性の判定ではありません。"
	defaultNotApprovedDetail   = "候補が承認されなかったため検証されませんでした。"
	defaultNotPlannableDetail  = "検証計画を作成できなかったため検証されませんでした。"
	defaultNotApprovableDetail = "承認条件を満たさなかったため検証されませんでした。"
)

var standardNotices = []string{
	"本レポートに記載された重大度（CVSS v3.1 スコアおよび暫定重大度）はクラス別テンプレート等に基づく目安であり、対象環境に固有のリスク評価ではありません。",
	"診断カバレッジにおいて未検証の箇所や、非該当（not_vulnerable）とされた箇所であっても、脆弱性が存在しないことを保証するものではありません。",
	"本レポートに記載された再現手順（curl コマンド例）は、明示的に許可された診断対象に対してのみ実行してください。また、本レポートの配布・共有範囲はオペレータの責任で管理してください。",
}

// CollectorDeps holds the read-only data sources used to assemble a Document.
type CollectorDeps struct {
	Findings      FindingsSource
	Statuses      CandidateStatusSource
	Investigation InvestigationSource
	AuthContexts  AuthContextInfoSource
	Secrets       mask.SecretSource
	MaxBodyBytes  int
	EngineVersion string
}

// Collector assembles a complete, ordered, masked intermediate Document from
// upstream read-only interfaces without performing any DB writes or outbound calls.
type Collector struct {
	deps CollectorDeps
}

// NewCollector constructs a Collector.
func NewCollector(deps CollectorDeps) *Collector {
	if deps.MaxBodyBytes <= 0 {
		deps.MaxBodyBytes = defaultMaxBodyBytes
	}
	if deps.EngineVersion == "" {
		deps.EngineVersion = EngineVersion
	}
	return &Collector{deps: deps}
}

// CollectParams identifies the generation metadata stamped into the Document.
type CollectParams struct {
	Project     *project.Project
	Generation  int
	GeneratedAt time.Time
	GeneratedBy string
}

// Collect gathers all inputs for params.Project and builds a deterministic Document
// together with the project-scoped EvidenceMasker (reused during LLM post-processing).
func (c *Collector) Collect(ctx context.Context, params CollectParams) (*Document, *EvidenceMasker, error) {
	if params.Project == nil {
		return nil, nil, fmt.Errorf("report: nil project")
	}
	projectID := params.Project.ID

	// Fail closed immediately if registered secrets cannot be loaded.
	masker, err := NewEvidenceMasker(ctx, projectID, c.deps.Secrets)
	if err != nil {
		return nil, nil, fmt.Errorf("report: load secrets for masking: %w", err)
	}

	var rawFindings []FindingInput
	if c.deps.Findings != nil {
		rawFindings, err = c.deps.Findings.Findings(ctx, projectID)
		if err != nil {
			return nil, nil, fmt.Errorf("report: load findings: %w", err)
		}
	}

	var statuses map[string]CandidateStatusInput
	if c.deps.Statuses != nil {
		statuses, err = c.deps.Statuses.CandidateStatuses(ctx, projectID)
		if err != nil {
			return nil, nil, fmt.Errorf("report: load candidate statuses: %w", err)
		}
	}
	if statuses == nil {
		statuses = map[string]CandidateStatusInput{}
	}

	var inv *InvestigationInput
	if c.deps.Investigation != nil {
		inv, err = c.deps.Investigation.Investigation(ctx, projectID)
		if err != nil {
			return nil, nil, fmt.Errorf("report: load investigation data: %w", err)
		}
	}
	if inv == nil {
		inv = &InvestigationInput{}
	}

	var authInfosList []AuthContextInfoInput
	if c.deps.AuthContexts != nil {
		authInfosList, err = c.deps.AuthContexts.AuthContextInfos(ctx, projectID)
		if err != nil {
			return nil, nil, fmt.Errorf("report: load auth context infos: %w", err)
		}
	}

	authInfosByName := make(map[string]AuthContextInfoInput, len(authInfosList))
	for _, info := range authInfosList {
		authInfosByName[info.Name] = info
	}

	endpointsByID := make(map[string]EndpointInput, len(inv.Endpoints))
	endpointsWithHandler := 0
	for _, ep := range inv.Endpoints {
		endpointsByID[ep.ID] = ep
		if ep.Handler != nil && ep.Handler.File != "" {
			endpointsWithHandler++
		}
	}

	candidatesByID := make(map[string]CandidateInput, len(inv.Candidates))
	for _, cand := range inv.Candidates {
		candidatesByID[cand.ID] = cand
	}

	// Process findings, build summary counts, and track verified candidate IDs.
	vulnerable := make([]Finding, 0)
	inconclusive := make([]Finding, 0)
	summary := Summary{}
	classVerdictCounts := make(map[string]*ClassSummary)
	verifiedIDs := make(map[string]struct{}, len(rawFindings))

	getClassSummary := func(cls string) *ClassSummary {
		cs, ok := classVerdictCounts[cls]
		if !ok {
			cs = &ClassSummary{Class: cls}
			classVerdictCounts[cls] = cs
		}
		return cs
	}

	for _, rf := range rawFindings {
		verifiedIDs[rf.CandidateID] = struct{}{}
		cs := getClassSummary(rf.Class)

		switch rf.Verdict {
		case VerdictNotVulnerable:
			summary.NotVulnerable++
			cs.NotVulnerable++
			// Spec: not_vulnerable findings MUST NOT have details included in Document.
			continue
		case VerdictVulnerable:
			summary.Vulnerable++
			cs.Vulnerable++
		default:
			// Treat inconclusive or any unknown non-vulnerable/non-not_vulnerable verdict as inconclusive.
			rf.Verdict = VerdictInconclusive
			summary.Inconclusive++
			cs.Inconclusive++
		}

		cand, hasCand := candidatesByID[rf.CandidateID]
		ep := buildEndpoint(rf.EndpointID, endpointsByID)
		var handlerLoc *SourceLocation
		if epInput, ok := endpointsByID[rf.EndpointID]; ok && epInput.Handler != nil {
			handlerLoc = sanitizeSourceLocation(epInput.Handler)
		}

		sourceLoc := sanitizeSourceLocation(rf.Source)
		if sourceLoc == nil && hasCand && cand.Source != nil {
			sourceLoc = sanitizeSourceLocation(cand.Source)
		}

		rationale := ""
		if hasCand {
			rationale = masker.MaskString(cand.Rationale)
		}
		tentative := rf.TentativeSeverity
		if tentative == "" && hasCand {
			tentative = cand.TentativeSeverity
		}

		evidence := ProcessEvidence(rf, masker, c.deps.MaxBodyBytes)
		severity := ComputeSeverity(rf.Verdict, rf.Class, tentative, evidence.Exchanges)

		var planNotes []string
		if st, ok := statuses[rf.CandidateID]; ok {
			planNotes = st.PlanNotes
		}
		repro := BuildReproductionSteps(evidence.Exchanges, planNotes, authInfosByName, masker)

		var incReason *InconclusiveReason
		var verifyNote *VerificationNote
		if rf.Verdict == VerdictInconclusive {
			code := rf.ReasonCode
			if code == "" {
				code = "inconclusive"
			}
			msg := strings.TrimSpace(rf.ReasonMessage)
			if msg == "" {
				msg = defaultInconclusiveMessage(code)
			}
			incReason = &InconclusiveReason{
				Code:    code,
				Message: masker.MaskString(msg),
			}
			if rf.LLMNote != nil && strings.TrimSpace(rf.LLMNote.Text) != "" {
				origin := rf.LLMNote.Origin
				if origin == "" {
					origin = "llm"
				}
				verifyNote = &VerificationNote{
					Origin:     origin,
					Text:       masker.MaskString(rf.LLMNote.Text),
					Model:      rf.LLMNote.Model,
					Disclaimer: verificationNoteDisclaimer,
				}
			}
		}

		finding := Finding{
			CandidateID:        rf.CandidateID,
			Verdict:            rf.Verdict,
			Class:              rf.Class,
			ClassName:          ClassDisplayName(rf.Class),
			Severity:           severity,
			Endpoint:           ep,
			Source:             sourceLoc,
			Handler:            handlerLoc,
			Rationale:          rationale,
			Reasoning:          masker.MaskString(rf.Reasoning),
			InconclusiveReason: incReason,
			VerificationNote:   verifyNote,
			Evidence:           evidence,
			Reproduction:       repro,
			Remediation: Remediation{
				Template: RemediationTemplateFor(rf.Class),
				LLM:      LLMRemediation{Status: LLMStatusDisabled},
			},
		}

		if rf.Verdict == VerdictVulnerable {
			vulnerable = append(vulnerable, finding)
			incrementSeverityCount(&summary.BySeverity, severity.Rating)
		} else {
			inconclusive = append(inconclusive, finding)
		}
	}

	// Deterministic ordering for vulnerable findings:
	// CVSS base score descending (nil CVSS last) -> Class -> Endpoint.ID -> CandidateID.
	slices.SortStableFunc(vulnerable, func(a, b Finding) int {
		sa, sb := findingSortScore(a), findingSortScore(b)
		if c := cmp.Compare(sb, sa); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Class, b.Class); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Endpoint.ID, b.Endpoint.ID); c != 0 {
			return c
		}
		return cmp.Compare(a.CandidateID, b.CandidateID)
	})

	// Deterministic ordering for inconclusive findings: Class -> Endpoint.ID -> CandidateID.
	slices.SortStableFunc(inconclusive, func(a, b Finding) int {
		if c := cmp.Compare(a.Class, b.Class); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Endpoint.ID, b.Endpoint.ID); c != 0 {
			return c
		}
		return cmp.Compare(a.CandidateID, b.CandidateID)
	})

	// Finalize Summary.ByClass sorted by Class ascending.
	summary.ByClass = make([]ClassSummary, 0, len(classVerdictCounts))
	for _, cs := range classVerdictCounts {
		summary.ByClass = append(summary.ByClass, *cs)
	}
	slices.SortFunc(summary.ByClass, func(a, b ClassSummary) int {
		return cmp.Compare(a.Class, b.Class)
	})

	coverage := buildCoverage(inv, endpointsWithHandler, verifiedIDs, classVerdictCounts, statuses, masker)
	placeholders := buildPlaceholders(authInfosList)
	overview := buildProjectOverview(params.Project)

	doc := &Document{
		SchemaVersion:        SchemaVersionV1,
		Generation:           params.Generation,
		GeneratedAt:          project.Timestamp(params.GeneratedAt.UTC()),
		GeneratedBy:          params.GeneratedBy,
		EngineVersion:        c.deps.EngineVersion,
		Project:              overview,
		Summary:              summary,
		Findings:             vulnerable,
		InconclusiveFindings: inconclusive,
		Coverage:             coverage,
		Placeholders:         placeholders,
		Notices:              slices.Clone(standardNotices),
	}
	return doc, masker, nil
}

func findingSortScore(f Finding) float64 {
	if f.Severity.CVSS == nil {
		return -1.0
	}
	return f.Severity.CVSS.BaseScore
}

func incrementSeverityCount(counts *SeverityCounts, rating string) {
	switch rating {
	case RatingCritical:
		counts.Critical++
	case RatingHigh:
		counts.High++
	case RatingMedium:
		counts.Medium++
	case RatingLow:
		counts.Low++
	default:
		counts.None++
	}
}

func buildEndpoint(endpointID string, byID map[string]EndpointInput) Endpoint {
	if ep, ok := byID[endpointID]; ok {
		return Endpoint{
			ID:     ep.ID,
			Method: ep.Method,
			Path:   ep.Path,
		}
	}
	method, pathPart, found := strings.Cut(strings.TrimSpace(endpointID), " ")
	if found {
		return Endpoint{ID: endpointID, Method: method, Path: pathPart}
	}
	return Endpoint{ID: endpointID, Method: "", Path: endpointID}
}

func sanitizeSourceLocation(loc *SourceLocation) *SourceLocation {
	if loc == nil || strings.TrimSpace(loc.File) == "" {
		return nil
	}
	cleaned := sanitizeRelativePath(loc.File)
	if cleaned == "" {
		return nil
	}
	line := loc.Line
	if line < 1 {
		line = 1
	}
	return &SourceLocation{File: cleaned, Line: line}
}

// sanitizeRelativePath ensures source paths are clean, slash-separated, and never absolute.
func sanitizeRelativePath(raw string) string {
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	if s == "" {
		return ""
	}
	s = path.Clean(s)
	s = strings.TrimLeft(s, "/")
	for strings.HasPrefix(s, "../") {
		s = strings.TrimPrefix(s, "../")
	}
	if s == "." || s == ".." {
		return ""
	}
	return s
}

func buildCoverage(
	inv *InvestigationInput,
	endpointsWithHandler int,
	verifiedIDs map[string]struct{},
	classVerdictCounts map[string]*ClassSummary,
	statuses map[string]CandidateStatusInput,
	masker *EvidenceMasker,
) Coverage {
	// Aggregate all warning counts (untruncated).
	warnCountMap := make(map[string]int)
	for _, w := range inv.Warnings {
		warnCountMap[w.Code]++
	}
	warningCounts := make([]WarningCount, 0, len(warnCountMap))
	for code, cnt := range warnCountMap {
		warningCounts = append(warningCounts, WarningCount{Code: code, Count: cnt})
	}
	slices.SortFunc(warningCounts, func(a, b WarningCount) int {
		return cmp.Compare(a.Code, b.Code)
	})

	warningsTruncated := len(inv.Warnings) > MaxCoverageWarnings
	limit := min(len(inv.Warnings), MaxCoverageWarnings)
	warnings := make([]CoverageWarning, 0, limit)
	for _, w := range inv.Warnings[:limit] {
		var filePtr *string
		if rel := sanitizeRelativePath(w.File); rel != "" {
			filePtr = &rel
		}
		var linePtr *int
		if w.Line > 0 {
			l := w.Line
			linePtr = &l
		}
		var epPtr *string
		if strings.TrimSpace(w.EndpointID) != "" {
			ep := w.EndpointID
			epPtr = &ep
		}
		warnings = append(warnings, CoverageWarning{
			Code:       w.Code,
			Message:    masker.MaskString(w.Message),
			File:       filePtr,
			Line:       linePtr,
			EndpointID: epPtr,
		})
	}

	// Candidate totals and unverified candidates.
	classCovMap := make(map[string]*CandidateClassCoverage)
	getClassCov := func(cls string) *CandidateClassCoverage {
		cc, ok := classCovMap[cls]
		if !ok {
			cc = &CandidateClassCoverage{Class: cls}
			classCovMap[cls] = cc
		}
		return cc
	}

	unverified := make([]UnverifiedCandidate, 0)
	for _, cand := range inv.Candidates {
		cc := getClassCov(cand.Class)
		cc.Total++

		if _, verified := verifiedIDs[cand.ID]; !verified {
			reason, reasonCode, detail := classifyUnverifiedReason(statuses[cand.ID])
			unverified = append(unverified, UnverifiedCandidate{
				CandidateID: cand.ID,
				Class:       cand.Class,
				EndpointID:  cand.EndpointID,
				Source:      sanitizeSourceLocation(cand.Source),
				Reason:      reason,
				ReasonCode:  reasonCode,
				Detail:      masker.MaskString(detail),
			})
		}
	}

	for cls, cs := range classVerdictCounts {
		cc := getClassCov(cls)
		verified := cs.Vulnerable + cs.Inconclusive + cs.NotVulnerable
		cc.Verified = verified
		cc.Vulnerable = cs.Vulnerable
		cc.Inconclusive = cs.Inconclusive
		cc.NotVulnerable = cs.NotVulnerable
		if cc.Total < verified {
			cc.Total = verified
		}
	}

	candidatesCov := make([]CandidateClassCoverage, 0, len(classCovMap))
	for _, cc := range classCovMap {
		candidatesCov = append(candidatesCov, *cc)
	}
	slices.SortFunc(candidatesCov, func(a, b CandidateClassCoverage) int {
		return cmp.Compare(a.Class, b.Class)
	})

	slices.SortStableFunc(unverified, func(a, b UnverifiedCandidate) int {
		if c := cmp.Compare(a.Class, b.Class); c != 0 {
			return c
		}
		if c := cmp.Compare(a.EndpointID, b.EndpointID); c != 0 {
			return c
		}
		return cmp.Compare(a.CandidateID, b.CandidateID)
	})

	return Coverage{
		EndpointsTotal:       len(inv.Endpoints),
		EndpointsWithHandler: endpointsWithHandler,
		WarningCounts:        warningCounts,
		Warnings:             warnings,
		WarningsTruncated:    warningsTruncated,
		Candidates:           candidatesCov,
		UnverifiedCandidates: unverified,
	}
}

// classifyUnverifiedReason resolves the unverified reason category using the
// required precedence: not_plannable -> not_approvable -> not_approved.
func classifyUnverifiedReason(st CandidateStatusInput) (reason string, reasonCode *string, detail string) {
	code := strings.TrimSpace(st.UnapprovableCode)
	msg := strings.TrimSpace(st.UnapprovableMessage)

	if !st.Approvable && code == UnverifiedNotPlannable {
		c := code
		if msg == "" {
			msg = defaultNotPlannableDetail
		}
		return UnverifiedNotPlannable, &c, msg
	}
	if !st.Approvable && code != "" {
		c := code
		if msg == "" {
			msg = defaultNotApprovableDetail
		}
		return UnverifiedNotApprovable, &c, msg
	}
	if msg == "" {
		msg = defaultNotApprovedDetail
	}
	return UnverifiedNotApproved, nil, msg
}

func buildPlaceholders(authInfos []AuthContextInfoInput) []Placeholder {
	out := make([]Placeholder, 0, len(authInfos))
	seen := make(map[string]struct{}, len(authInfos))
	for _, info := range authInfos {
		if info.Name == "" || info.Name == anonymousAuthContext || len(info.Headers) == 0 {
			continue
		}
		if _, dup := seen[info.Name]; dup {
			continue
		}
		seen[info.Name] = struct{}{}
		hdrs := slices.Clone(info.Headers)
		out = append(out, Placeholder{
			Placeholder: PlaceholderFor(info.Name),
			AuthContext: info.Name,
			Kind:        info.Kind,
			Headers:     hdrs,
		})
	}
	slices.SortFunc(out, func(a, b Placeholder) int {
		return cmp.Compare(a.AuthContext, b.AuthContext)
	})
	return out
}

func buildProjectOverview(p *project.Project) ProjectOverview {
	domains := slices.Clone(p.AllowedAPIDomains)
	if domains == nil {
		domains = []string{}
	}
	var startedAt, finishedAt *project.Timestamp
	for _, tr := range p.Transitions {
		if tr.From != nil && *tr.From == project.StateAwaitingApproval && tr.To == project.StateVerifying {
			ts := tr.At
			startedAt = &ts
		}
		if tr.From != nil && *tr.From == project.StateVerifying && tr.To == project.StateReporting {
			ts := tr.At
			finishedAt = &ts
		}
	}
	return ProjectOverview{
		ID:                     p.ID.String(),
		Name:                   p.Name,
		StartURL:               p.StartURL,
		AllowedAPIDomains:      domains,
		VerificationStartedAt:  startedAt,
		VerificationFinishedAt: finishedAt,
	}
}

func defaultInconclusiveMessage(code string) string {
	switch code {
	case "verify_timeout":
		return "動的検証がタイムアウトしたため判定を保留しました。"
	case "verify_error":
		return "動的検証中にエラーが発生したため判定を保留しました。"
	case "check_unavailable":
		return "対象のチェックプラグインが利用できないため判定を保留しました。"
	case "contract_violation":
		return "チェック実行時の契約違反により判定を保留しました。"
	default:
		return "明確な判定に至らなかったため判定を保留しました。"
	}
}
