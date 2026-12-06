package approval

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/project"
)

// ProjectLocker acquires a FOR UPDATE lock on a project row and returns its state.
// *project.Service satisfies this interface.
type ProjectLocker interface {
	LockState(ctx context.Context, tx pgx.Tx, projectID uuid.UUID) (project.State, error)
}

// Auditor records approval audit events inside the caller's transaction.
// *audit.Recorder satisfies this interface.
type Auditor interface {
	RecordApproval(ctx context.Context, q audit.DBTX, in audit.ApprovalInput) (uuid.UUID, error)
}

// ApprovedEntry represents one candidate newly approved by POST /projects/{id}/approvals.
type ApprovedEntry struct {
	CandidateID string `json:"candidate_id"`
	PlanHash    string `json:"plan_hash"`
	Via         string `json:"via"`
}

// SkippedEntry represents one candidate skipped during class-level approval.
type SkippedEntry struct {
	CandidateID string `json:"candidate_id"`
	Reason      string `json:"reason"`
}

// ApproveResponse is the 200 JSON body returned by POST /projects/{id}/approvals.
type ApproveResponse struct {
	Approved      []ApprovedEntry `json:"approved"`
	Unchanged     []string        `json:"unchanged"`
	Skipped       []SkippedEntry  `json:"skipped"`
	ApprovedTotal int             `json:"approved_total"`
}

// ServiceOption customizes a Service.
type ServiceOption func(*Service)

// WithClock overrides the clock used for approved_at timestamps.
func WithClock(fn func() time.Time) ServiceOption {
	return func(s *Service) {
		if fn != nil {
			s.now = fn
		}
	}
}

// Service coordinates candidate/class approvals with row locking and transactional audit trail.
type Service struct {
	pool          *pgxpool.Pool
	projects      ProjectLocker
	planRepo      *plan.Repository
	approvalRepo  *Repository
	auditor       Auditor
	registrations map[model.VulnClass]checks.Registration
	now           func() time.Time
}

// NewService constructs an approval Service.
func NewService(
	pool *pgxpool.Pool,
	projects ProjectLocker,
	planRepo *plan.Repository,
	approvalRepo *Repository,
	auditor Auditor,
	registry *checks.Registry,
	opts ...ServiceOption,
) *Service {
	regs := make(map[model.VulnClass]checks.Registration)
	if registry != nil {
		for _, r := range registry.List() {
			regs[r.Class] = r
		}
	}
	s := &Service{
		pool:          pool,
		projects:      projects,
		planRepo:      planRepo,
		approvalRepo:  approvalRepo,
		auditor:       auditor,
		registrations: regs,
		now:           func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// Approve validates and applies an ApprovalRequest for projectID on behalf of operatorID.
func (s *Service) Approve(ctx context.Context, projectID uuid.UUID, operatorID string, req ApprovalRequest) (*ApproveResponse, error) {
	return s.ApproveParsed(ctx, projectID, operatorID, req, nil)
}

// ApproveParsed executes the transactional approval flow using a pre-parsed request
// and any syntax/format error collected prior to opening the transaction so that
// project existence (404) and state (409) take precedence over 422 invalid_request.
func (s *Service) ApproveParsed(
	ctx context.Context,
	projectID uuid.UUID,
	operatorID string,
	req ApprovalRequest,
	parseErr error,
) (*ApproveResponse, error) {
	if operatorID == "" {
		return nil, errors.New("approval: operator id is required")
	}
	if s.projects == nil {
		return nil, errors.New("approval: project locker is not configured")
	}
	if s.auditor == nil {
		return nil, errors.New("approval: auditor is not configured")
	}

	var resp *ApproveResponse
	err := db.WithTx(ctx, s.pool, func(txCtx context.Context, tx pgx.Tx) error {
		// 1. Lock project row (FOR UPDATE) and check state == awaiting_approval.
		state, lockErr := s.projects.LockState(txCtx, tx, projectID)
		if lockErr != nil {
			if errors.Is(lockErr, project.ErrNotFound) {
				return ErrProjectNotFound
			}
			return fmt.Errorf("approval: lock project state: %w", lockErr)
		}
		if state != project.StateAwaitingApproval {
			return &ErrInvalidState{Current: state}
		}

		// 2. Return request syntax/format error if any (422 invalid_request).
		if parseErr != nil {
			return parseErr
		}

		// 3. Load candidates, plans, and active approvals inside the same transaction.
		orderedCands, cErr := loadOrderedCandidates(txCtx, tx, projectID)
		if cErr != nil {
			return cErr
		}
		candsByID := make(map[string]checks.Candidate, len(orderedCands))
		for _, c := range orderedCands {
			candsByID[c.ID] = c
		}

		plansByID, pErr := s.planRepo.ListMapByProject(txCtx, tx, projectID)
		if pErr != nil {
			return pErr
		}

		activeByID, aErr := s.approvalRepo.ListActiveMapByProject(txCtx, tx, projectID)
		if aErr != nil {
			return aErr
		}

		// 4. Validate all elements; reject entire request if any element fails.
		if valErr := ValidateApprovalElements(req, candsByID, plansByID, s.registrations); valErr != nil {
			return valErr
		}

		// 5. Resolve approval targets: explicit candidates take precedence over classes.
		type pendingApproval struct {
			rec         Record
			destructive bool
		}
		var (
			toInsert           []pendingApproval
			approved           = make([]ApprovedEntry, 0)
			unchanged          = make([]string, 0)
			skipped            = make([]SkippedEntry, 0)
			handledByCandidate = make(map[string]bool)
			requestedCandIDs   = make([]string, 0, len(req.Candidates))
		)

		now := s.now().UTC().Truncate(time.Microsecond)

		for _, c := range req.Candidates {
			requestedCandIDs = append(requestedCandIDs, c.ID)
			if handledByCandidate[c.ID] {
				continue
			}
			handledByCandidate[c.ID] = true

			pl := plansByID[c.ID]
			if active, exists := activeByID[c.ID]; exists && active.PlanHash == pl.PlanHash {
				unchanged = append(unchanged, c.ID)
				continue
			}
			destrConfirmed := pl.Destructive && c.ConfirmDestructive
			rec := Record{
				ID:                   uuid.New(),
				ProjectID:            projectID,
				CandidateID:          c.ID,
				PlanHash:             pl.PlanHash,
				Via:                  ViaCandidate,
				DestructiveConfirmed: destrConfirmed,
				ApprovedBy:           operatorID,
				ApprovedAt:           now,
			}
			toInsert = append(toInsert, pendingApproval{rec: rec, destructive: pl.Destructive})
			approved = append(approved, ApprovedEntry{
				CandidateID: c.ID,
				PlanHash:    pl.PlanHash,
				Via:         ViaCandidate,
			})
		}

		requestedClasses := make(map[model.VulnClass]bool, len(req.Classes))
		for _, cls := range req.Classes {
			requestedClasses[model.VulnClass(cls)] = true
		}

		if len(requestedClasses) > 0 {
			for _, cand := range orderedCands {
				if !requestedClasses[cand.Class] {
					continue
				}
				if handledByCandidate[cand.ID] {
					continue
				}
				pl, hasPlan := plansByID[cand.ID]
				isDestructive := false
				if hasPlan {
					isDestructive = pl.Destructive
				} else if reg, ok := s.registrations[cand.Class]; ok {
					isDestructive = reg.Destructive
				}
				if isDestructive {
					skipped = append(skipped, SkippedEntry{
						CandidateID: cand.ID,
						Reason:      SkipDestructiveRequiresIndividual,
					})
					continue
				}
				if !hasPlan {
					skipped = append(skipped, SkippedEntry{
						CandidateID: cand.ID,
						Reason:      plan.ReasonNotPlanned,
					})
					continue
				}
				if !pl.Approvable {
					skipped = append(skipped, SkippedEntry{
						CandidateID: cand.ID,
						Reason:      pl.UnapprovableCode,
					})
					continue
				}
				if active, exists := activeByID[cand.ID]; exists && active.PlanHash == pl.PlanHash {
					unchanged = append(unchanged, cand.ID)
					continue
				}
				rec := Record{
					ID:                   uuid.New(),
					ProjectID:            projectID,
					CandidateID:          cand.ID,
					PlanHash:             pl.PlanHash,
					Via:                  ViaClass,
					DestructiveConfirmed: false,
					ApprovedBy:           operatorID,
					ApprovedAt:           now,
				}
				toInsert = append(toInsert, pendingApproval{rec: rec, destructive: false})
				approved = append(approved, ApprovedEntry{
					CandidateID: cand.ID,
					PlanHash:    pl.PlanHash,
					Via:         ViaClass,
				})
			}
		}

		// 6. Persist new approvals and record audit event in the same transaction.
		if len(toInsert) > 0 {
			auditCands := make([]audit.ApprovalCandidate, 0, len(toInsert))
			for _, item := range toInsert {
				if insErr := s.approvalRepo.InsertTx(txCtx, tx, item.rec); insErr != nil {
					return insErr
				}
				auditCands = append(auditCands, audit.ApprovalCandidate{
					ID:                   item.rec.CandidateID,
					PlanHash:             item.rec.PlanHash,
					Via:                  item.rec.Via,
					Destructive:          item.destructive,
					DestructiveConfirmed: item.rec.DestructiveConfirmed,
				})
			}
			if _, audErr := s.auditor.RecordApproval(txCtx, tx, audit.ApprovalInput{
				ProjectID:             projectID,
				Actor:                 audit.Operator(operatorID),
				Operation:             audit.ApprovalGranted,
				Candidates:            auditCands,
				RequestedCandidateIDs: requestedCandIDs,
				Classes:               req.Classes,
			}); audErr != nil {
				return audErr
			}
		}

		resp = &ApproveResponse{
			Approved:      approved,
			Unchanged:     unchanged,
			Skipped:       skipped,
			ApprovedTotal: len(activeByID) + len(toInsert),
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}
