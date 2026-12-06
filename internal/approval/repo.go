package approval

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/plan"
)

// Approval status values returned in candidate views.
const (
	StatusNone        = "none"
	StatusApproved    = "approved"
	StatusInvalidated = "invalidated"
)

// Approval via values recording how a candidate was approved.
const (
	ViaCandidate = "candidate"
	ViaClass     = "class"
)

// Invalidation reason codes persisted in candidate_approvals and audit events.
const (
	InvalidationPlanChanged        = "plan_changed"
	InvalidationBecameUnapprovable = "became_unapprovable"
)

// DBTX is satisfied by pgx.Tx, *pgxpool.Pool, and *pgx.Conn.
type DBTX interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Record represents one row in candidate_approvals.
type Record struct {
	ID                   uuid.UUID
	ProjectID            uuid.UUID
	CandidateID          string
	PlanHash             string
	Via                  string
	DestructiveConfirmed bool
	ApprovedBy           string
	ApprovedAt           time.Time
	InvalidatedAt        *time.Time
	InvalidatedBy        *string
	InvalidationReason   *string
}

// CandidateState summarizes the current approval state of one candidate.
type CandidateState struct {
	Status string
	Active *Record
}

// Repository persists and reads candidate_approvals rows.
// Rows are never deleted; invalidation is a single write-once UPDATE.
type Repository struct {
	pool *pgxpool.Pool
}

// NewRepository creates an approval Repository backed by pool.
func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool}
}

// InsertTx inserts a new active approval row.
func (r *Repository) InsertTx(ctx context.Context, q DBTX, rec Record) error {
	if q == nil {
		q = r.pool
	}
	id := rec.ID
	if id == uuid.Nil {
		id = uuid.New()
	}
	approvedAt := rec.ApprovedAt
	if approvedAt.IsZero() {
		approvedAt = time.Now().UTC()
	}
	approvedAt = approvedAt.UTC().Truncate(time.Microsecond)

	if _, err := q.Exec(ctx, `
		INSERT INTO candidate_approvals (
			id, project_id, candidate_id, plan_hash, via,
			destructive_confirmed, approved_by, approved_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		id, rec.ProjectID, rec.CandidateID, rec.PlanHash, rec.Via,
		rec.DestructiveConfirmed, rec.ApprovedBy, approvedAt,
	); err != nil {
		return fmt.Errorf("approval: insert approval for %q: %w", rec.CandidateID, err)
	}
	return nil
}

// InvalidateTx marks an active approval row as invalidated once.
// Returns (true, nil) if the row was active and invalidated, or (false, nil)
// if the row does not exist or was already invalidated.
func (r *Repository) InvalidateTx(
	ctx context.Context,
	q DBTX,
	approvalID uuid.UUID,
	invalidatedBy, reason string,
	invalidatedAt time.Time,
) (bool, error) {
	if q == nil {
		q = r.pool
	}
	if invalidatedAt.IsZero() {
		invalidatedAt = time.Now().UTC()
	}
	invalidatedAt = invalidatedAt.UTC().Truncate(time.Microsecond)

	tag, err := q.Exec(ctx, `
		UPDATE candidate_approvals
		SET invalidated_at      = $2,
		    invalidated_by      = $3,
		    invalidation_reason = $4
		WHERE id = $1 AND invalidated_at IS NULL`,
		approvalID, invalidatedAt, invalidatedBy, reason,
	)
	if err != nil {
		return false, fmt.Errorf("approval: invalidate %s: %w", approvalID, err)
	}
	return tag.RowsAffected() == 1, nil
}

// ListActiveByProject returns all active (non-invalidated) approvals for projectID.
func (r *Repository) ListActiveByProject(ctx context.Context, q DBTX, projectID uuid.UUID) ([]Record, error) {
	if q == nil {
		q = r.pool
	}
	rows, err := q.Query(ctx, `
		SELECT id, project_id, candidate_id, plan_hash, via,
		       destructive_confirmed, approved_by, approved_at,
		       invalidated_at, invalidated_by, invalidation_reason
		FROM candidate_approvals
		WHERE project_id = $1 AND invalidated_at IS NULL
		ORDER BY candidate_id ASC`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("approval: list active approvals: %w", err)
	}
	defer rows.Close()

	out := make([]Record, 0)
	for rows.Next() {
		rec, scanErr := scanApprovalRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("approval: iterate active approvals: %w", err)
	}
	return out, nil
}

// ListActiveMapByProject returns active approvals for projectID keyed by candidate_id.
func (r *Repository) ListActiveMapByProject(ctx context.Context, q DBTX, projectID uuid.UUID) (map[string]Record, error) {
	list, err := r.ListActiveByProject(ctx, q, projectID)
	if err != nil {
		return nil, err
	}
	m := make(map[string]Record, len(list))
	for _, rec := range list {
		m[rec.CandidateID] = rec
	}
	return m, nil
}

// ListStatesByProject derives the current approval state (approved / invalidated)
// for every candidate that has at least one row in candidate_approvals.
// Candidates absent from the returned map have status "none".
func (r *Repository) ListStatesByProject(ctx context.Context, q DBTX, projectID uuid.UUID) (map[string]CandidateState, error) {
	if q == nil {
		q = r.pool
	}
	rows, err := q.Query(ctx, `
		SELECT id, project_id, candidate_id, plan_hash, via,
		       destructive_confirmed, approved_by, approved_at,
		       invalidated_at, invalidated_by, invalidation_reason
		FROM candidate_approvals
		WHERE project_id = $1
		ORDER BY candidate_id ASC, approved_at ASC`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("approval: list approval states: %w", err)
	}
	defer rows.Close()

	states := make(map[string]CandidateState)
	for rows.Next() {
		rec, scanErr := scanApprovalRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		if rec.InvalidatedAt == nil {
			rCopy := rec
			states[rec.CandidateID] = CandidateState{
				Status: StatusApproved,
				Active: &rCopy,
			}
			continue
		}
		if _, exists := states[rec.CandidateID]; !exists {
			states[rec.CandidateID] = CandidateState{
				Status: StatusInvalidated,
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("approval: iterate approval states: %w", err)
	}
	return states, nil
}

// Ensure *Repository implements plan.ApprovalInvalidator.
var _ plan.ApprovalInvalidator = (*Repository)(nil)

// ListActiveForReplan implements plan.ApprovalInvalidator.
func (r *Repository) ListActiveForReplan(ctx context.Context, q plan.DBTX, projectID uuid.UUID) ([]plan.ActiveApproval, error) {
	list, err := r.ListActiveByProject(ctx, q, projectID)
	if err != nil {
		return nil, err
	}
	out := make([]plan.ActiveApproval, 0, len(list))
	for _, rec := range list {
		out = append(out, plan.ActiveApproval{
			ID:                   rec.ID,
			CandidateID:          rec.CandidateID,
			PlanHash:             rec.PlanHash,
			DestructiveConfirmed: rec.DestructiveConfirmed,
		})
	}
	return out, nil
}

// InvalidateForReplan implements plan.ApprovalInvalidator.
func (r *Repository) InvalidateForReplan(
	ctx context.Context,
	q plan.DBTX,
	approvalID uuid.UUID,
	invalidatedBy, reason string,
	invalidatedAt time.Time,
) (bool, error) {
	return r.InvalidateTx(ctx, q, approvalID, invalidatedBy, reason, invalidatedAt)
}

func scanApprovalRow(rows pgx.Rows) (Record, error) {
	var (
		rec           Record
		approvedAt    time.Time
		invalidatedAt *time.Time
	)
	if err := rows.Scan(
		&rec.ID, &rec.ProjectID, &rec.CandidateID, &rec.PlanHash, &rec.Via,
		&rec.DestructiveConfirmed, &rec.ApprovedBy, &approvedAt,
		&invalidatedAt, &rec.InvalidatedBy, &rec.InvalidationReason,
	); err != nil {
		return Record{}, fmt.Errorf("approval: scan approval row: %w", err)
	}
	rec.ApprovedAt = approvedAt.UTC()
	if invalidatedAt != nil {
		t := invalidatedAt.UTC()
		rec.InvalidatedAt = &t
	}
	return rec, nil
}
