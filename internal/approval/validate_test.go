package approval_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/approval"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/plan/plantest"
)

func TestValidateApprovalRequest(t *testing.T) {
	t.Run("parse_errors", func(t *testing.T) {
		cases := []struct {
			name      string
			body      string
			wantField string
		}{
			{name: "malformed_json", body: `{bad`, wantField: "body"},
			{name: "unknown_key", body: `{"candidate_ids":["c-1"]}`, wantField: "body"},
			{name: "both_arrays_empty", body: `{"candidates":[],"classes":[]}`, wantField: "body"},
			{name: "both_arrays_missing", body: `{}`, wantField: "body"},
			{name: "invalid_class_format", body: `{"classes":["Bad-Class"]}`, wantField: "classes[0]"},
			{name: "empty_candidate_id", body: `{"candidates":[{"id":""}]}`, wantField: "candidates[0].id"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := approval.ParseApprovalRequest([]byte(tc.body))
				var ae *apierr.Error
				if !errors.As(err, &ae) {
					t.Fatalf("got err = %v, want *apierr.Error", err)
				}
				if ae.Status != http.StatusUnprocessableEntity || ae.Code != apierr.CodeInvalidRequest {
					t.Fatalf("status=%d code=%q, want 422 invalid_request", ae.Status, ae.Code)
				}
				found := false
				for _, d := range ae.Details {
					if d.Field == tc.wantField {
						found = true
					}
				}
				if !found {
					t.Fatalf("details = %+v, want field %q", ae.Details, tc.wantField)
				}
			})
		}
	})

	cands := map[string]checks.Candidate{
		"c-1": {ID: "c-1", Class: plantest.ClassSafe},
		"c-2": {ID: "c-2", Class: plantest.ClassDestructive},
		"c-3": {ID: "c-3", Class: plantest.ClassSafe},
	}
	plans := map[string]plan.PlanResult{
		"c-1": {CandidateID: "c-1", Approvable: true, Destructive: false, PlanHash: "h1"},
		"c-2": {CandidateID: "c-2", Approvable: true, Destructive: true, PlanHash: "h2"},
		"c-3": {CandidateID: "c-3", Approvable: false, Destructive: false, UnapprovableCode: plan.ReasonNotPlannable},
	}
	regs := map[model.VulnClass]checks.Registration{
		plantest.ClassSafe:        {Class: plantest.ClassSafe, Destructive: false},
		plantest.ClassDestructive: {Class: plantest.ClassDestructive, Destructive: true},
	}

	t.Run("semantic_validation_table", func(t *testing.T) {
		cases := []struct {
			name        string
			req         approval.ApprovalRequest
			wantErr     bool
			wantDetails []apierr.Detail
		}{
			{
				name: "valid_non_destructive_ignores_confirm_destructive",
				req: approval.ApprovalRequest{
					Candidates: []approval.CandidateApprovalInput{
						{ID: "c-1", ConfirmDestructive: true},
					},
				},
				wantErr: false,
			},
			{
				name: "valid_destructive_with_hash_and_confirm",
				req: approval.ApprovalRequest{
					Candidates: []approval.CandidateApprovalInput{
						{ID: "c-2", PlanHash: "h2", ConfirmDestructive: true},
					},
				},
				wantErr: false,
			},
			{
				name: "candidate_not_found",
				req: approval.ApprovalRequest{
					Candidates: []approval.CandidateApprovalInput{{ID: "c-9"}},
				},
				wantErr:     true,
				wantDetails: []apierr.Detail{{Field: "candidates[0]", Reason: approval.RejectCandidateNotFound}},
			},
			{
				name: "candidate_not_approvable",
				req: approval.ApprovalRequest{
					Candidates: []approval.CandidateApprovalInput{{ID: "c-3"}},
				},
				wantErr:     true,
				wantDetails: []apierr.Detail{{Field: "candidates[0]", Reason: approval.RejectCandidateNotApprovable}},
			},
			{
				name: "non_destructive_plan_hash_mismatch",
				req: approval.ApprovalRequest{
					Candidates: []approval.CandidateApprovalInput{{ID: "c-1", PlanHash: "h0"}},
				},
				wantErr:     true,
				wantDetails: []apierr.Detail{{Field: "candidates[0]", Reason: approval.RejectPlanHashMismatch}},
			},
			{
				name: "destructive_missing_hash_and_confirm_collects_both",
				req: approval.ApprovalRequest{
					Candidates: []approval.CandidateApprovalInput{{ID: "c-2"}},
				},
				wantErr: true,
				wantDetails: []apierr.Detail{
					{Field: "candidates[0]", Reason: approval.RejectPlanHashRequired},
					{Field: "candidates[0]", Reason: approval.RejectDestructiveConfirmationRequired},
				},
			},
			{
				name: "destructive_missing_confirm_only",
				req: approval.ApprovalRequest{
					Candidates: []approval.CandidateApprovalInput{{ID: "c-2", PlanHash: "h2"}},
				},
				wantErr:     true,
				wantDetails: []apierr.Detail{{Field: "candidates[0]", Reason: approval.RejectDestructiveConfirmationRequired}},
			},
			{
				name: "unregistered_class",
				req: approval.ApprovalRequest{
					Classes: []string{"unknown_class"},
				},
				wantErr:     true,
				wantDetails: []apierr.Detail{{Field: "classes[0]", Reason: approval.RejectClassNotRegistered}},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := approval.ValidateApprovalElements(tc.req, cands, plans, regs)
				if !tc.wantErr {
					if err != nil {
						t.Fatalf("unexpected error: %v", err)
					}
					return
				}
				var ae *apierr.Error
				if !errors.As(err, &ae) {
					t.Fatalf("got err = %v, want *apierr.Error", err)
				}
				if ae.Status != http.StatusUnprocessableEntity || ae.Code != apierr.CodeApprovalRejected {
					t.Fatalf("status=%d code=%q, want 422 approval_rejected", ae.Status, ae.Code)
				}
				if len(ae.Details) != len(tc.wantDetails) {
					t.Fatalf("details = %+v, want %+v", ae.Details, tc.wantDetails)
				}
				for i, want := range tc.wantDetails {
					if ae.Details[i] != want {
						t.Errorf("details[%d] = %+v, want %+v", i, ae.Details[i], want)
					}
				}
			})
		}
	})
}
