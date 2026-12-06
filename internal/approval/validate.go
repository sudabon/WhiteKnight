package approval

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/plan"
)

// MaxApprovalRequestBytes is the maximum accepted body size for POST /projects/{id}/approvals (1 MiB).
const MaxApprovalRequestBytes = 1 << 20

// Rejection reason codes reported in 422 approval_rejected details.
const (
	RejectCandidateNotFound               = "candidate_not_found"
	RejectCandidateNotApprovable          = "candidate_not_approvable"
	RejectPlanHashMismatch                = "plan_hash_mismatch"
	RejectPlanHashRequired                = "plan_hash_required"
	RejectDestructiveConfirmationRequired = "destructive_confirmation_required"
	RejectClassNotRegistered              = "class_not_registered"
)

// Skip reason codes reported in 200 response skipped entries for class approvals.
const (
	SkipDestructiveRequiresIndividual = "destructive_requires_individual_approval"
)

// CandidateApprovalInput is one element of the "candidates" array in POST /projects/{id}/approvals.
type CandidateApprovalInput struct {
	ID                 string `json:"id"`
	PlanHash           string `json:"plan_hash"`
	ConfirmDestructive bool   `json:"confirm_destructive"`
}

// ApprovalRequest is the JSON request body for POST /projects/{id}/approvals.
type ApprovalRequest struct {
	Candidates []CandidateApprovalInput `json:"candidates"`
	Classes    []string                 `json:"classes"`
}

// ParseApprovalRequest decodes raw JSON strictly (rejecting unknown fields,
// trailing data, empty requests, blank candidate IDs, and malformed class names).
// Any failure is returned as a 422 invalid_request *apierr.Error.
func ParseApprovalRequest(raw []byte) (ApprovalRequest, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return ApprovalRequest{}, apierr.InvalidRequest(
			"invalid approval request",
			apierr.Detail{Field: "body", Reason: "request body must be valid JSON"},
		)
	}

	var req ApprovalRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return ApprovalRequest{}, apierr.InvalidRequest(
			"invalid approval request",
			apierr.Detail{Field: "body", Reason: err.Error()},
		)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ApprovalRequest{}, apierr.InvalidRequest(
			"invalid approval request",
			apierr.Detail{Field: "body", Reason: "unexpected trailing data"},
		)
	}

	var details []apierr.Detail
	if len(req.Candidates) == 0 && len(req.Classes) == 0 {
		details = append(details, apierr.Detail{
			Field:  "body",
			Reason: "at least one of candidates or classes must be non-empty",
		})
	}
	for i, c := range req.Candidates {
		if strings.TrimSpace(c.ID) == "" {
			details = append(details, apierr.Detail{
				Field:  fmt.Sprintf("candidates[%d].id", i),
				Reason: "must not be empty",
			})
		}
	}
	for i, cls := range req.Classes {
		if !model.VulnClass(cls).Valid() {
			details = append(details, apierr.Detail{
				Field:  fmt.Sprintf("classes[%d]", i),
				Reason: "invalid class identifier",
			})
		}
	}
	if len(details) > 0 {
		return ApprovalRequest{}, apierr.InvalidRequest("invalid approval request", details...)
	}
	return req, nil
}

// ValidateApprovalElements validates every requested candidate and class against
// the project's persisted candidates, plans, and registered Checks. All violations
// are collected and returned together as a 422 approval_rejected *apierr.Error.
func ValidateApprovalElements(
	req ApprovalRequest,
	candidatesByID map[string]checks.Candidate,
	plansByID map[string]plan.PlanResult,
	registrations map[model.VulnClass]checks.Registration,
) error {
	var details []apierr.Detail

	for i, c := range req.Candidates {
		field := fmt.Sprintf("candidates[%d]", i)
		if _, exists := candidatesByID[c.ID]; !exists {
			details = append(details, apierr.Detail{
				Field:  field,
				Reason: RejectCandidateNotFound,
			})
			continue
		}
		pl, hasPlan := plansByID[c.ID]
		if !hasPlan || !pl.Approvable {
			details = append(details, apierr.Detail{
				Field:  field,
				Reason: RejectCandidateNotApprovable,
			})
			continue
		}

		if pl.Destructive {
			if c.PlanHash == "" {
				details = append(details, apierr.Detail{
					Field:  field,
					Reason: RejectPlanHashRequired,
				})
			} else if c.PlanHash != pl.PlanHash {
				details = append(details, apierr.Detail{
					Field:  field,
					Reason: RejectPlanHashMismatch,
				})
			}
			if !c.ConfirmDestructive {
				details = append(details, apierr.Detail{
					Field:  field,
					Reason: RejectDestructiveConfirmationRequired,
				})
			}
		} else {
			// Non-destructive candidate: confirm_destructive is ignored; plan_hash is verified if provided.
			if c.PlanHash != "" && c.PlanHash != pl.PlanHash {
				details = append(details, apierr.Detail{
					Field:  field,
					Reason: RejectPlanHashMismatch,
				})
			}
		}
	}

	for i, cls := range req.Classes {
		if _, ok := registrations[model.VulnClass(cls)]; !ok {
			details = append(details, apierr.Detail{
				Field:  fmt.Sprintf("classes[%d]", i),
				Reason: RejectClassNotRegistered,
			})
		}
	}

	if len(details) > 0 {
		return apierr.ApprovalRejected("approval request rejected", details...)
	}
	return nil
}
