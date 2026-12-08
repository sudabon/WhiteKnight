package approval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/plan"
)

// PlanIntegrityError is returned by ApprovedPlans when any active approval
// fails the three-way hash integrity check (recomputed plan.Hash vs
// candidate_plans.plan_hash vs candidate_approvals.plan_hash) or references a
// missing/unapprovable plan.
type PlanIntegrityError struct {
	CandidateID    string
	ApprovalHash   string
	StoredPlanHash string
	RecomputedHash string
	Reason         string
}

func (e *PlanIntegrityError) Error() string {
	return fmt.Sprintf("approval: plan integrity check failed for candidate %q: %s", e.CandidateID, e.Reason)
}

// ApprovalInfo carries the active approval metadata handed off to dynamic verification.
type ApprovalInfo struct {
	By                   string
	At                   time.Time
	Via                  string
	DestructiveConfirmed bool
}

// ApprovedPlan is an integrity-verified approved candidate plan handed off to dynamic verification (#11).
type ApprovedPlan struct {
	Candidate   checks.Candidate
	BaseURL     string
	Requests    []checks.PlannedRequest
	Credentials []plan.CredBinding
	PlanHash    string
	Destructive bool
	Approval    ApprovalInfo
}

// ApprovedPlans loads all actively approved candidate plans for projectID,
// recomputes plan.Hash for every row, and verifies that the recomputed hash,
// candidate_plans.plan_hash, and candidate_approvals.plan_hash all match.
// If any row fails integrity verification, (*PlanIntegrityError) is returned
// along with nil plans (fail closed).
func ApprovedPlans(ctx context.Context, q DBTX, projectID uuid.UUID) ([]ApprovedPlan, error) {
	if q == nil {
		return nil, errors.New("approval: database handle is required")
	}

	rows, err := q.Query(ctx, `
		SELECT
			c.id, c.class, c.endpoint_id, c.source_file, c.source_line,
			c.discriminator, c.rationale, c.tentative_severity, c.rule_ids,
			a.plan_hash, a.via, a.destructive_confirmed, a.approved_by, a.approved_at,
			p.approvable, p.destructive, p.base_url, p.requests, p.credentials, p.plan_hash
		FROM candidate_approvals a
		JOIN candidates c
			ON c.project_id = a.project_id AND c.id = a.candidate_id
		LEFT JOIN candidate_plans p
			ON p.project_id = a.project_id AND p.candidate_id = a.candidate_id
		WHERE a.project_id = $1 AND a.invalidated_at IS NULL
		ORDER BY c.class ASC, c.endpoint_id ASC, c.source_file ASC, c.source_line ASC, c.id ASC`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("approval: query approved plans: %w", err)
	}
	defer rows.Close()

	out := make([]ApprovedPlan, 0)
	for rows.Next() {
		var (
			id, classStr, epID, srcFile, disc, rationale, sevStr string
			srcLine                                              int
			ruleIDs                                              []string

			appHash, appVia, appBy string
			appDestrConfirmed      bool
			appAt                  time.Time

			planApprovable  *bool
			planDestructive *bool
			planBaseURL     *string
			reqsJSON        []byte
			credsJSON       []byte
			storedPlanHash  *string
		)
		if scanErr := rows.Scan(
			&id, &classStr, &epID, &srcFile, &srcLine,
			&disc, &rationale, &sevStr, &ruleIDs,
			&appHash, &appVia, &appDestrConfirmed, &appBy, &appAt,
			&planApprovable, &planDestructive, &planBaseURL, &reqsJSON, &credsJSON, &storedPlanHash,
		); scanErr != nil {
			return nil, fmt.Errorf("approval: scan approved plan: %w", scanErr)
		}

		if planApprovable == nil || !*planApprovable || storedPlanHash == nil || *storedPlanHash == "" || planBaseURL == nil {
			stored := ""
			if storedPlanHash != nil {
				stored = *storedPlanHash
			}
			return nil, &PlanIntegrityError{
				CandidateID:    id,
				ApprovalHash:   appHash,
				StoredPlanHash: stored,
				Reason:         "active approval references missing or unapprovable plan",
			}
		}

		var reqs []checks.PlannedRequest
		if len(reqsJSON) > 0 {
			if uErr := json.Unmarshal(reqsJSON, &reqs); uErr != nil {
				return nil, &PlanIntegrityError{
					CandidateID:    id,
					ApprovalHash:   appHash,
					StoredPlanHash: *storedPlanHash,
					Reason:         fmt.Sprintf("corrupt stored requests: %v", uErr),
				}
			}
		}
		var creds []plan.CredBinding
		if len(credsJSON) > 0 {
			if uErr := json.Unmarshal(credsJSON, &creds); uErr != nil {
				return nil, &PlanIntegrityError{
					CandidateID:    id,
					ApprovalHash:   appHash,
					StoredPlanHash: *storedPlanHash,
					Reason:         fmt.Sprintf("corrupt stored credentials: %v", uErr),
				}
			}
		}

		recomputed, hashErr := plan.Hash(reqs, creds)
		if hashErr != nil {
			return nil, &PlanIntegrityError{
				CandidateID:    id,
				ApprovalHash:   appHash,
				StoredPlanHash: *storedPlanHash,
				Reason:         fmt.Sprintf("failed to recompute plan hash: %v", hashErr),
			}
		}

		if recomputed != *storedPlanHash || *storedPlanHash != appHash {
			return nil, &PlanIntegrityError{
				CandidateID:    id,
				ApprovalHash:   appHash,
				StoredPlanHash: *storedPlanHash,
				RecomputedHash: recomputed,
				Reason:         "recomputed hash, stored plan hash, and approval hash do not match",
			}
		}

		if len(ruleIDs) == 0 {
			ruleIDs = nil
		}
		destructive := false
		if planDestructive != nil {
			destructive = *planDestructive
		}

		out = append(out, ApprovedPlan{
			Candidate: checks.Candidate{
				ID:            id,
				Class:         model.VulnClass(classStr),
				Endpoint:      model.EndpointRef{ID: epID},
				SourceRef:     &model.SourceLocation{File: srcFile, Line: srcLine},
				Discriminator: disc,
				Rationale:     rationale,
				Tentative:     model.Severity(sevStr),
				RuleIDs:       ruleIDs,
			},
			BaseURL:     *planBaseURL,
			Requests:    reqs,
			Credentials: creds,
			PlanHash:    recomputed,
			Destructive: destructive,
			Approval: ApprovalInfo{
				By:                   appBy,
				At:                   appAt.UTC(),
				Via:                  appVia,
				DestructiveConfirmed: appDestrConfirmed,
			},
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("approval: iterate approved plans: %w", err)
	}
	return out, nil
}
