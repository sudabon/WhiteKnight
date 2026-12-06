package plan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/project"
)

// Invalidation reason codes shared with candidate_approvals and audit events.
const (
	InvalidationReasonPlanChanged        = "plan_changed"
	InvalidationReasonBecameUnapprovable = "became_unapprovable"
)

// PlanUpserter upserts a single candidate plan inside a caller's transaction.
// *Repository satisfies this interface.
type PlanUpserter interface {
	UpsertTx(ctx context.Context, q DBTX, res PlanResult) error
}

// ActiveApproval describes an active approval row inspected during replanning.
type ActiveApproval struct {
	ID                   uuid.UUID
	CandidateID          string
	PlanHash             string
	DestructiveConfirmed bool
}

// ApprovalInvalidator reads active approvals and invalidates stale ones within a transaction.
type ApprovalInvalidator interface {
	ListActiveForReplan(ctx context.Context, q DBTX, projectID uuid.UUID) ([]ActiveApproval, error)
	InvalidateForReplan(ctx context.Context, q DBTX, approvalID uuid.UUID, invalidatedBy, reason string, invalidatedAt time.Time) (bool, error)
}

// ApprovalAuditor records approval invalidation audit events inside a transaction.
// *audit.Recorder satisfies this interface.
type ApprovalAuditor interface {
	RecordApproval(ctx context.Context, q audit.DBTX, in audit.ApprovalInput) (uuid.UUID, error)
}

// ReplannerOption customizes a Replanner.
type ReplannerOption func(*Replanner)

// WithReplanTimeout overrides the total timeout budget for replanning a project.
func WithReplanTimeout(d time.Duration) ReplannerOption {
	return func(r *Replanner) {
		if d > 0 {
			r.replanTimeout = d
		}
	}
}

// WithReplanClock overrides the clock used for invalidation timestamps.
func WithReplanClock(fn func() time.Time) ReplannerOption {
	return func(r *Replanner) {
		if fn != nil {
			r.now = fn
		}
	}
}

// Replanner implements authctx.ChangeHook. When an auth context is created or
// deleted while the project is in awaiting_approval, it regenerates all
// candidate plans inside the same transaction and invalidates any active
// approvals whose plan hash changed or became unapprovable.
type Replanner struct {
	authSource    AuthInfoSource
	planner       *Planner
	upserter      PlanUpserter
	approvals     ApprovalInvalidator
	auditor       ApprovalAuditor
	replanTimeout time.Duration
	now           func() time.Time
}

// Ensure *Replanner implements authctx.ChangeHook.
var _ authctx.ChangeHook = (*Replanner)(nil)

// NewReplanner constructs a Replanner.
func NewReplanner(
	authSource AuthInfoSource,
	planner *Planner,
	upserter PlanUpserter,
	approvals ApprovalInvalidator,
	auditor ApprovalAuditor,
	opts ...ReplannerOption,
) *Replanner {
	r := &Replanner{
		authSource:    authSource,
		planner:       planner,
		upserter:      upserter,
		approvals:     approvals,
		auditor:       auditor,
		replanTimeout: config.DefaultReplanTimeout,
		now:           func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	return r
}

// OnAuthContextChange implements authctx.ChangeHook inside authctx's transaction
// (which already holds a FOR UPDATE lock on the project row).
func (r *Replanner) OnAuthContextChange(ctx context.Context, tx pgx.Tx, ev authctx.ChangeEvent) error {
	if ev.ProjectState != project.StateAwaitingApproval {
		return nil
	}
	if r == nil || r.authSource == nil || r.planner == nil || r.upserter == nil || r.approvals == nil || r.auditor == nil {
		return errors.New("plan: replanner is not fully configured")
	}

	replanCtx, cancel := context.WithTimeout(ctx, r.replanTimeout)
	defer cancel()

	var startURL string
	if err := tx.QueryRow(replanCtx, `SELECT start_url FROM projects WHERE id = $1`, ev.ProjectID).Scan(&startURL); err != nil {
		return fmt.Errorf("plan: replan load project start_url: %w", err)
	}

	cands, err := loadOrderedCandidatesTx(replanCtx, tx, ev.ProjectID)
	if err != nil {
		return err
	}

	canonicalModel, err := loadCanonicalModelTx(replanCtx, tx, ev.ProjectID)
	if err != nil {
		return err
	}

	authInfos, err := r.authSource.PlanningInfo(replanCtx, tx, ev.ProjectID)
	if err != nil {
		return fmt.Errorf("plan: replan load auth info: %w", err)
	}

	activeList, err := r.approvals.ListActiveForReplan(replanCtx, tx, ev.ProjectID)
	if err != nil {
		return fmt.Errorf("plan: replan list active approvals: %w", err)
	}
	activeByID := make(map[string]ActiveApproval, len(activeList))
	for _, a := range activeList {
		activeByID[a.CandidateID] = a
	}

	now := r.now().UTC().Truncate(time.Microsecond)

	for _, cand := range cands {
		if cErr := replanCtx.Err(); cErr != nil {
			return fmt.Errorf("plan: replan timeout/cancelled: %w", cErr)
		}

		res, planErr := r.planner.PlanOne(replanCtx, ev.ProjectID, startURL, cand, canonicalModel, authInfos)
		if planErr != nil {
			return fmt.Errorf("plan: replan candidate %q: %w", cand.ID, planErr)
		}

		if upErr := r.upserter.UpsertTx(replanCtx, tx, res); upErr != nil {
			return fmt.Errorf("plan: replan save candidate %q: %w", cand.ID, upErr)
		}

		act, hasActive := activeByID[cand.ID]
		if !hasActive {
			continue
		}

		var (
			invalidate bool
			reason     string
			newHashPtr *string
		)
		switch {
		case !res.Approvable:
			invalidate = true
			reason = InvalidationReasonBecameUnapprovable
		case res.PlanHash != act.PlanHash:
			invalidate = true
			reason = InvalidationReasonPlanChanged
			nh := res.PlanHash
			newHashPtr = &nh
		}

		if !invalidate {
			continue
		}

		updated, invErr := r.approvals.InvalidateForReplan(replanCtx, tx, act.ID, ev.OperatorID, reason, now)
		if invErr != nil {
			return fmt.Errorf("plan: replan invalidate approval %s: %w", act.ID, invErr)
		}
		if !updated {
			return fmt.Errorf("plan: replan approval %s was not active", act.ID)
		}

		if _, audErr := r.auditor.RecordApproval(replanCtx, tx, audit.ApprovalInput{
			ProjectID: ev.ProjectID,
			Actor:     audit.Operator(ev.OperatorID),
			Operation: audit.ApprovalInvalidated,
			Candidates: []audit.ApprovalCandidate{
				{
					ID:                   cand.ID,
					PlanHash:             act.PlanHash,
					NewPlanHash:          newHashPtr,
					Destructive:          res.Destructive,
					DestructiveConfirmed: act.DestructiveConfirmed,
				},
			},
			Reason: reason,
			Trigger: &audit.ApprovalTrigger{
				AuthContext: ev.Name,
				Operation:   ev.Op,
			},
		}); audErr != nil {
			return fmt.Errorf("plan: replan record invalidation audit for %q: %w", cand.ID, audErr)
		}
	}

	return nil
}

func loadOrderedCandidatesTx(ctx context.Context, q DBTX, projectID uuid.UUID) ([]checks.Candidate, error) {
	rows, err := q.Query(ctx, `
		SELECT id, class, endpoint_id, source_file, source_line,
		       discriminator, rationale, tentative_severity, rule_ids
		FROM candidates
		WHERE project_id = $1
		ORDER BY class ASC, endpoint_id ASC, source_file ASC, source_line ASC, id ASC`,
		projectID,
	)
	if err != nil {
		return nil, fmt.Errorf("plan: replan query candidates: %w", err)
	}
	defer rows.Close()

	out := make([]checks.Candidate, 0)
	for rows.Next() {
		var (
			id, classStr, epID, srcFile, disc, rationale, sevStr string
			srcLine                                              int
			ruleIDs                                              []string
		)
		if scanErr := rows.Scan(&id, &classStr, &epID, &srcFile, &srcLine, &disc, &rationale, &sevStr, &ruleIDs); scanErr != nil {
			return nil, fmt.Errorf("plan: replan scan candidate: %w", scanErr)
		}
		if len(ruleIDs) == 0 {
			ruleIDs = nil
		}
		out = append(out, checks.Candidate{
			ID:            id,
			Class:         model.VulnClass(classStr),
			Endpoint:      model.EndpointRef{ID: epID},
			SourceRef:     &model.SourceLocation{File: srcFile, Line: srcLine},
			Discriminator: disc,
			Rationale:     rationale,
			Tentative:     model.Severity(sevStr),
			RuleIDs:       ruleIDs,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("plan: replan iterate candidates: %w", err)
	}
	return out, nil
}

func loadCanonicalModelTx(ctx context.Context, q DBTX, projectID uuid.UUID) (*model.CanonicalModel, error) {
	var raw []byte
	err := q.QueryRow(ctx, `SELECT model FROM investigation_models WHERE project_id = $1`, projectID).Scan(&raw)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("plan: replan load canonical model: %w", err)
	}
	var m model.CanonicalModel
	if uErr := json.Unmarshal(raw, &m); uErr != nil {
		return nil, fmt.Errorf("plan: replan unmarshal canonical model: %w", uErr)
	}
	return &m, nil
}
