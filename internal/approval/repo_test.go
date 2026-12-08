package approval_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/approval"
	"github.com/sudabon/whiteknight/internal/project"
)

func TestApprovalRepository(t *testing.T) {
	ctx := context.Background()
	pool := newPool(t)
	projectSvc := project.NewService(pool)
	projectID := seedProject(t, pool, projectSvc)
	seedCandidate(t, pool, projectID, "c-1", "x_safe", "GET /items")

	repo := approval.NewRepository(pool)

	// 1. Initial state: absent (status none).
	states, err := repo.ListStatesByProject(ctx, nil, projectID)
	if err != nil {
		t.Fatalf("ListStatesByProject: %v", err)
	}
	if _, exists := states["c-1"]; exists {
		t.Fatalf("expected no state for c-1 initially, got %+v", states["c-1"])
	}

	// 2. Insert active approval -> approved.
	id1 := uuid.New()
	now := time.Now().UTC().Truncate(time.Microsecond)
	if insErr := repo.InsertTx(ctx, nil, approval.Record{
		ID:                   id1,
		ProjectID:            projectID,
		CandidateID:          "c-1",
		PlanHash:             "h1",
		Via:                  approval.ViaCandidate,
		DestructiveConfirmed: false,
		ApprovedBy:           "op-1",
		ApprovedAt:           now,
	}); insErr != nil {
		t.Fatalf("InsertTx 1: %v", insErr)
	}

	states, err = repo.ListStatesByProject(ctx, nil, projectID)
	if err != nil {
		t.Fatal(err)
	}
	if states["c-1"].Status != approval.StatusApproved || states["c-1"].Active == nil || states["c-1"].Active.PlanHash != "h1" {
		t.Fatalf("state after insert = %+v", states["c-1"])
	}

	// 3. Invalidate once -> invalidated.
	updated, err := repo.InvalidateTx(ctx, nil, id1, "op-2", approval.InvalidationPlanChanged, now.Add(time.Second))
	if err != nil || !updated {
		t.Fatalf("first InvalidateTx: updated=%t err=%v", updated, err)
	}
	states, err = repo.ListStatesByProject(ctx, nil, projectID)
	if err != nil {
		t.Fatal(err)
	}
	if states["c-1"].Status != approval.StatusInvalidated || states["c-1"].Active != nil {
		t.Fatalf("state after invalidate = %+v", states["c-1"])
	}

	// 4. Attempting to invalidate the already-invalidated row again must affect 0 rows.
	updatedAgain, err := repo.InvalidateTx(ctx, nil, id1, "op-3", approval.InvalidationBecameUnapprovable, now.Add(2*time.Second))
	if err != nil {
		t.Fatalf("second InvalidateTx err: %v", err)
	}
	if updatedAgain {
		t.Fatalf("expected second InvalidateTx to return false (write-once)")
	}

	// 5. Re-approve with new hash -> approved again.
	id2 := uuid.New()
	if insErr := repo.InsertTx(ctx, nil, approval.Record{
		ID:                   id2,
		ProjectID:            projectID,
		CandidateID:          "c-1",
		PlanHash:             "h2",
		Via:                  approval.ViaCandidate,
		DestructiveConfirmed: false,
		ApprovedBy:           "op-1",
		ApprovedAt:           now.Add(3 * time.Second),
	}); insErr != nil {
		t.Fatalf("InsertTx 2: %v", insErr)
	}

	states, err = repo.ListStatesByProject(ctx, nil, projectID)
	if err != nil {
		t.Fatal(err)
	}
	if states["c-1"].Status != approval.StatusApproved || states["c-1"].Active == nil || states["c-1"].Active.PlanHash != "h2" {
		t.Fatalf("state after re-approve = %+v", states["c-1"])
	}
}
