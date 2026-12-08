package report

import (
	"context"

	"github.com/google/uuid"
)

// FindingsSource supplies finalized verification findings and their recorded
// evidence exchanges for a project.
type FindingsSource interface {
	Findings(ctx context.Context, projectID uuid.UUID) ([]FindingInput, error)
}

// CandidateStatusSource supplies approval status, unapprovable/unplannable
// reasons, and dry-run plan step notes for a project's candidates.
type CandidateStatusSource interface {
	CandidateStatuses(ctx context.Context, projectID uuid.UUID) (map[string]CandidateStatusInput, error)
}

// InvestigationSource supplies the normalized endpoints (with resolved
// handlers), proposed candidates, and investigation warnings for a project.
type InvestigationSource interface {
	Investigation(ctx context.Context, projectID uuid.UUID) (*InvestigationInput, error)
}

// AuthContextInfoSource supplies non-secret authentication context metadata
// (name, kind, credential header names) for placeholder rendering.
type AuthContextInfoSource interface {
	AuthContextInfos(ctx context.Context, projectID uuid.UUID) ([]AuthContextInfoInput, error)
}
