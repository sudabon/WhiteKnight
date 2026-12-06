package investigation

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/static"
)

// ProposedBatch pairs a Check's class with the raw candidates returned by Propose.
type ProposedBatch struct {
	CheckClass model.VulnClass
	Candidates []checks.Candidate
}

// ValidateAndMergeCandidates validates each proposed candidate against the
// investigation-pipeline rules, emits candidate_rejected warnings for invalid
// ones, derives deterministic IDs via checks.CandidateID, merges duplicates
// (same class, endpoint, SourceRef file:line, and discriminator), and sorts
// the result by (class, endpoint, source_file, source_line, id).
func ValidateAndMergeCandidates(srcRoot string, m *model.CanonicalModel, batches []ProposedBatch) ([]checks.Candidate, []static.Warning) {
	mergedByID := make(map[string]*mergeAcc)
	var rejected []static.Warning

	for _, batch := range batches {
		for _, cand := range batch.Candidates {
			if reason := validateProposedCandidate(srcRoot, m, batch.CheckClass, cand); reason != "" {
				w := static.Warning{
					Code:       static.WarnCandidateRejected,
					Message:    fmt.Sprintf("candidate from check %q rejected: %s", batch.CheckClass, reason),
					EndpointID: cand.Endpoint.ID,
					Detail: map[string]any{
						"class":  string(batch.CheckClass),
						"reason": reason,
					},
				}
				if cand.SourceRef != nil {
					if cand.SourceRef.Validate() == nil {
						w.File = cand.SourceRef.File
						w.Line = cand.SourceRef.Line
					}
				}
				rejected = append(rejected, w)
				continue
			}

			// Derive deterministic ID using check-plugin-framework's canonical formula.
			id := checks.CandidateID(cand)
			cand.ID = id
			srcCopy := *cand.SourceRef
			cand.SourceRef = &srcCopy

			if acc, exists := mergedByID[id]; exists {
				acc.merge(cand)
			} else {
				mergedByID[id] = newMergeAcc(cand)
			}
		}
	}

	merged := make([]checks.Candidate, 0, len(mergedByID))
	for _, acc := range mergedByID {
		merged = append(merged, acc.build())
	}

	sortCandidates(merged)
	sortWarnings(rejected)
	return merged, rejected
}

func validateProposedCandidate(srcRoot string, m *model.CanonicalModel, checkClass model.VulnClass, c checks.Candidate) string {
	if c.Class != checkClass {
		return fmt.Sprintf("candidate class %q does not match check class %q", c.Class, checkClass)
	}
	if c.SourceRef == nil {
		return "SourceRef is required"
	}
	if err := c.SourceRef.Validate(); err != nil {
		return fmt.Sprintf("invalid SourceRef: %v", err)
	}
	if err := verifyFileWithinRoot(srcRoot, c.SourceRef.File); err != nil {
		return err.Error()
	}
	if strings.TrimSpace(c.Rationale) == "" {
		return "rationale must not be empty"
	}
	if !c.Tentative.Valid() {
		return fmt.Sprintf("invalid tentative severity %q", c.Tentative)
	}
	if c.Endpoint.ID != "" {
		if _, ok := m.EndpointByID(c.Endpoint.ID); !ok {
			return fmt.Sprintf("endpoint %q does not exist in canonical model", c.Endpoint.ID)
		}
	}
	return ""
}

func verifyFileWithinRoot(srcRoot, relSlash string) error {
	if srcRoot == "" {
		return fmt.Errorf("source root is unavailable")
	}
	cleanRoot := filepath.Clean(srcRoot)
	full := filepath.Join(cleanRoot, filepath.FromSlash(relSlash))
	rel, err := filepath.Rel(cleanRoot, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("SourceRef %q escapes source root", relSlash)
	}
	fi, err := os.Lstat(full)
	if err != nil {
		return fmt.Errorf("SourceRef file %q does not exist in source root", relSlash)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("SourceRef file %q is not a regular file", relSlash)
	}
	return nil
}

type mergeAcc struct {
	base          checks.Candidate
	rationales    []string
	rationaleSeen map[string]bool
	ruleIDSet     map[string]bool
	maxSeverity   model.Severity
}

func newMergeAcc(c checks.Candidate) *mergeAcc {
	acc := &mergeAcc{
		base:          c,
		rationaleSeen: make(map[string]bool),
		ruleIDSet:     make(map[string]bool),
		maxSeverity:   c.Tentative,
	}
	acc.addRationale(c.Rationale)
	acc.addRuleIDs(c.RuleIDs)
	return acc
}

func (a *mergeAcc) merge(c checks.Candidate) {
	a.addRationale(c.Rationale)
	if c.Tentative.Rank() > a.maxSeverity.Rank() {
		a.maxSeverity = c.Tentative
	}
	a.addRuleIDs(c.RuleIDs)
}

func (a *mergeAcc) addRationale(r string) {
	trimmed := strings.TrimSpace(r)
	if trimmed == "" || a.rationaleSeen[trimmed] {
		return
	}
	a.rationaleSeen[trimmed] = true
	a.rationales = append(a.rationales, trimmed)
}

func (a *mergeAcc) addRuleIDs(ids []string) {
	for _, id := range ids {
		if id != "" {
			a.ruleIDSet[id] = true
		}
	}
}

func (a *mergeAcc) build() checks.Candidate {
	out := a.base
	out.Rationale = strings.Join(a.rationales, "\n")
	out.Tentative = a.maxSeverity
	if len(a.ruleIDSet) > 0 {
		out.RuleIDs = make([]string, 0, len(a.ruleIDSet))
		for id := range a.ruleIDSet {
			out.RuleIDs = append(out.RuleIDs, id)
		}
		slices.Sort(out.RuleIDs)
	} else {
		out.RuleIDs = nil
	}
	return out
}

func sortCandidates(cands []checks.Candidate) {
	slices.SortFunc(cands, func(a, b checks.Candidate) int {
		if c := cmp.Compare(a.Class, b.Class); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Endpoint.ID, b.Endpoint.ID); c != 0 {
			return c
		}
		aFile, aLine := "", 0
		if a.SourceRef != nil {
			aFile, aLine = a.SourceRef.File, a.SourceRef.Line
		}
		bFile, bLine := "", 0
		if b.SourceRef != nil {
			bFile, bLine = b.SourceRef.File, b.SourceRef.Line
		}
		if c := cmp.Compare(aFile, bFile); c != 0 {
			return c
		}
		if c := cmp.Compare(aLine, bLine); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
}

func sortWarnings(ws []static.Warning) {
	slices.SortFunc(ws, func(a, b static.Warning) int {
		if c := cmp.Compare(a.Code, b.Code); c != 0 {
			return c
		}
		if c := cmp.Compare(a.File, b.File); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Line, b.Line); c != 0 {
			return c
		}
		if c := cmp.Compare(a.EndpointID, b.EndpointID); c != 0 {
			return c
		}
		return cmp.Compare(a.Message, b.Message)
	})
}
