package plan

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/investigation"
	"github.com/sudabon/whiteknight/internal/project"
)

// PostStepName is the registered name of the verification planning post-step.
const PostStepName = "verification_planning"

// ProjectGetter loads project metadata (including start_url).
type ProjectGetter interface {
	Get(ctx context.Context, id uuid.UUID) (*project.Project, error)
}

// BatchPlanStore persists a batch of candidate plans atomically while the
// project is still investigating. *Repository satisfies this interface.
type BatchPlanStore interface {
	SaveBatchIfInvestigating(ctx context.Context, projectID uuid.UUID, results []PlanResult) (bool, error)
}

// PlanningStep implements investigation.PostStep to generate and persist
// verification plans for every saved candidate before transitioning to
// awaiting_approval.
type PlanningStep struct {
	projects   ProjectGetter
	authSource AuthInfoSource
	planner    *Planner
	store      BatchPlanStore
}

// Ensure *PlanningStep implements investigation.PostStep.
var _ investigation.PostStep = (*PlanningStep)(nil)

// NewPlanningStep constructs a PlanningStep.
func NewPlanningStep(
	projects ProjectGetter,
	authSource AuthInfoSource,
	planner *Planner,
	store BatchPlanStore,
) *PlanningStep {
	return &PlanningStep{
		projects:   projects,
		authSource: authSource,
		planner:    planner,
		store:      store,
	}
}

// Name returns "verification_planning".
func (s *PlanningStep) Name() string {
	return PostStepName
}

// Run plans every candidate in order and commits all results in a single
// transaction if the project is still investigating.
func (s *PlanningStep) Run(ctx context.Context, in investigation.PostStepInput) error {
	if s == nil || s.projects == nil || s.authSource == nil || s.planner == nil || s.store == nil {
		return errors.New("plan: planning step is not fully configured")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	proj, err := s.projects.Get(ctx, in.ProjectID)
	if err != nil {
		return fmt.Errorf("load project: %w", err)
	}

	authInfos, err := s.authSource.PlanningInfo(ctx, nil, in.ProjectID)
	if err != nil {
		return fmt.Errorf("load auth context planning info: %w", err)
	}

	results := make([]PlanResult, 0, len(in.Candidates))
	for _, cand := range in.Candidates {
		if cErr := ctx.Err(); cErr != nil {
			return cErr
		}
		res, planErr := s.planner.PlanOne(ctx, in.ProjectID, proj.StartURL, cand, in.Model, authInfos)
		if planErr != nil {
			return planErr
		}
		results = append(results, res)
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if _, err := s.store.SaveBatchIfInvestigating(ctx, in.ProjectID, results); err != nil {
		return fmt.Errorf("save candidate plans: %w", err)
	}
	return nil
}
