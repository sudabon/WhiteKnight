package plan_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/project"
)

func TestPlanRepository(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	projectSvc := project.NewService(pool)
	repo := plan.NewRepository(pool)

	t.Run("save_and_read_roundtrip_and_upsert", func(t *testing.T) {
		projectID := seedProject(t, pool, projectSvc)
		if _, err := projectSvc.Transition(ctx, project.TransitionRequest{
			ProjectID: projectID,
			To:        project.StateInvestigating,
			Actor:     "op-1",
		}); err != nil {
			t.Fatalf("transition investigating: %v", err)
		}

		seedCandidate(t, pool, projectID, "c-1", "x_safe", "GET /orders/{id}")
		seedCandidate(t, pool, projectID, "c-2", "x_destructive", "DELETE /orders/{id}")

		reqs := []checks.PlannedRequest{
			{
				AuthCtx: "userA",
				Method:  "GET",
				URL:     "https://api.example.com/v1/orders/1",
				Headers: map[string]string{"Accept": "application/json"},
				Body:    []byte{0x00, 0x01, 0xff},
				Note:    "read order",
			},
		}
		creds := []plan.CredBinding{
			{
				AuthCtx: "userA",
				Headers: []plan.HeaderDisplay{
					{Name: "Authorization", Value: "Bearer {{auth:userA}}"},
				},
			},
		}
		h, err := plan.Hash(reqs, creds)
		if err != nil {
			t.Fatalf("Hash: %v", err)
		}

		now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
		batch := []plan.PlanResult{
			{
				ProjectID:   projectID,
				CandidateID: "c-1",
				Approvable:  true,
				Destructive: false,
				BaseURL:     "https://api.example.com/v1",
				Requests:    reqs,
				Credentials: creds,
				PlanHash:    h,
				PlannedAt:   now,
			},
			{
				ProjectID:           projectID,
				CandidateID:         "c-2",
				Approvable:          false,
				Destructive:         true,
				UnapprovableCode:    plan.ReasonNotPlannable,
				UnapprovableMessage: "missing order ID hints",
				PlannedAt:           now,
			},
		}

		saved, err := repo.SaveBatchIfInvestigating(ctx, projectID, batch)
		if err != nil {
			t.Fatalf("SaveBatchIfInvestigating: %v", err)
		}
		if !saved {
			t.Fatal("expected saved=true")
		}

		got, err := repo.ListByProject(ctx, nil, projectID)
		if err != nil {
			t.Fatalf("ListByProject: %v", err)
		}
		if len(got) != 2 {
			t.Fatalf("len(got) = %d, want 2", len(got))
		}
		if diff := cmp.Diff(batch[0], got[0]); diff != "" {
			t.Fatalf("c-1 mismatch (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff(batch[1], got[1]); diff != "" {
			t.Fatalf("c-2 mismatch (-want +got):\n%s", diff)
		}

		// Candidate-level UPSERT updates existing row cleanly.
		updated := batch[1]
		updated.Approvable = true
		updated.BaseURL = "https://api.example.com/v1"
		updated.Requests = reqs
		updated.Credentials = creds
		updated.PlanHash = h
		updated.UnapprovableCode = ""
		updated.UnapprovableMessage = ""
		if uErr := repo.UpsertTx(ctx, nil, updated); uErr != nil {
			t.Fatalf("UpsertTx: %v", uErr)
		}
		gotOne, ok, err := repo.Get(ctx, nil, projectID, "c-2")
		if err != nil || !ok {
			t.Fatalf("Get(c-2): ok=%t err=%v", ok, err)
		}
		if diff := cmp.Diff(updated, gotOne); diff != "" {
			t.Fatalf("c-2 after upsert mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("does_not_write_when_project_is_cancelled", func(t *testing.T) {
		projectID := seedProject(t, pool, projectSvc)
		if _, err := projectSvc.Transition(ctx, project.TransitionRequest{
			ProjectID: projectID,
			To:        project.StateInvestigating,
			Actor:     "op-1",
		}); err != nil {
			t.Fatalf("transition investigating: %v", err)
		}
		seedCandidate(t, pool, projectID, "c-1", "x_safe", "GET /items")

		if _, err := projectSvc.Cancel(ctx, projectID, "op-1"); err != nil {
			t.Fatalf("cancel project: %v", err)
		}

		saved, err := repo.SaveBatchIfInvestigating(ctx, projectID, []plan.PlanResult{
			{
				ProjectID:           projectID,
				CandidateID:         "c-1",
				Approvable:          false,
				Destructive:         false,
				UnapprovableCode:    plan.ReasonNotPlannable,
				UnapprovableMessage: "should not be written",
				PlannedAt:           time.Now().UTC(),
			},
		})
		if err != nil {
			t.Fatalf("SaveBatchIfInvestigating: %v", err)
		}
		if saved {
			t.Fatal("expected saved=false when project is cancelled")
		}

		got, err := repo.ListByProject(ctx, nil, projectID)
		if err != nil {
			t.Fatalf("ListByProject: %v", err)
		}
		if len(got) != 0 {
			t.Fatalf("expected 0 rows after cancelled save, got %d", len(got))
		}
	})
}
