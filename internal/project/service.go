package project

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/db"
)

const maxFailureMessageRunes = 1000

var failureCodePattern = regexp.MustCompile(`^[a-z][a-z_]*$`)

// ErrInvalidState is returned when a requested state transition is not permitted
// from the project's current state.
type ErrInvalidState struct {
	Current State
}

func (e *ErrInvalidState) Error() string {
	return fmt.Sprintf("invalid state transition from current state %q", e.Current)
}

// ErrInvalidFailure is returned when failure details violate state transition rules.
var ErrInvalidFailure = errors.New("project: invalid failure details")

// TransitionHook is invoked inside the same database transaction as every project
// creation (null -> created) and state transition. Returning an error rolls back
// the entire transaction.
type TransitionHook interface {
	OnTransition(ctx context.Context, tx pgx.Tx, tr Transition) error
}

// TransitionHookFunc adapts a function to TransitionHook.
type TransitionHookFunc func(ctx context.Context, tx pgx.Tx, tr Transition) error

// OnTransition calls f(ctx, tx, tr).
func (f TransitionHookFunc) OnTransition(ctx context.Context, tx pgx.Tx, tr Transition) error {
	return f(ctx, tx, tr)
}

// JobCanceller notifies the async job runner to cancel any running work for a project.
type JobCanceller interface {
	CancelProject(projectID uuid.UUID)
}

// TransitionRequest describes a requested state transition.
type TransitionRequest struct {
	ProjectID uuid.UUID
	From      []State // Optional expected source states; if non-empty, current state must be in From.
	To        State
	Actor     string
	Failure   *Failure
	// Reason explains the transition. For transitions to failed it defaults to the failure code.
	Reason string
}

// CancelReason is the reason recorded for operator-requested cancellations.
const CancelReason = "cancel_requested"

// ServiceOption customizes a project Service.
type ServiceOption func(*Service)

// WithClock overrides the clock used for project and transition timestamps.
func WithClock(fn func() time.Time) ServiceOption {
	return func(s *Service) {
		if fn != nil {
			s.now = fn
		}
	}
}

// WithTransitionHooks registers hooks executed within every state transition transaction.
func WithTransitionHooks(hooks ...TransitionHook) ServiceOption {
	return func(s *Service) {
		for _, h := range hooks {
			if h != nil {
				s.hooks = append(s.hooks, h)
			}
		}
	}
}

// WithJobCanceller sets the JobCanceller invoked after a cancellation commits.
func WithJobCanceller(c JobCanceller) ServiceOption {
	return func(s *Service) {
		s.canceller = c
	}
}

// Service enforces the project state machine and coordinates persistence and hooks.
type Service struct {
	pool      *pgxpool.Pool
	repo      *Repository
	now       func() time.Time
	hooks     []TransitionHook
	canceller JobCanceller
}

// NewService constructs a project Service backed by pool.
func NewService(pool *pgxpool.Pool, opts ...ServiceOption) *Service {
	s := &Service{
		pool: pool,
		repo: NewRepository(pool),
		now:  func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// SetJobCanceller attaches a JobCanceller after Service construction to break wiring cycles.
func (s *Service) SetJobCanceller(c JobCanceller) {
	s.canceller = c
}

// AddTransitionHook appends a TransitionHook to the service.
func (s *Service) AddTransitionHook(h TransitionHook) {
	if h != nil {
		s.hooks = append(s.hooks, h)
	}
}

// Repository returns the underlying project Repository.
func (s *Service) Repository() *Repository {
	return s.repo
}

// Get retrieves a project with its transition history.
func (s *Service) Get(ctx context.Context, id uuid.UUID) (*Project, error) {
	return s.repo.Get(ctx, id)
}

// List returns paginated project summaries.
func (s *Service) List(ctx context.Context, params ListParams) (ListResult, error) {
	return s.repo.List(ctx, params)
}

// LockState acquires a FOR UPDATE row lock on projectID within tx and returns its current state.
func (s *Service) LockState(ctx context.Context, tx pgx.Tx, projectID uuid.UUID) (State, error) {
	var stateStr string
	err := tx.QueryRow(ctx, `SELECT state FROM projects WHERE id = $1 FOR UPDATE`, projectID).Scan(&stateStr)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("lock project state: %w", err)
	}
	return State(stateStr), nil
}

// Transition executes a state transition in its own database transaction.
func (s *Service) Transition(ctx context.Context, req TransitionRequest) (Transition, error) {
	var tr Transition
	err := db.WithTx(ctx, s.pool, func(txCtx context.Context, tx pgx.Tx) error {
		var err error
		tr, err = s.TransitionTx(txCtx, tx, req)
		return err
	})
	if err != nil {
		return Transition{}, err
	}
	return tr, nil
}

// TransitionTx executes a state transition within the caller's transaction:
//  1. Locks the project row with FOR UPDATE
//  2. Validates current state against req.From and the transition table
//  3. Updates projects (state, state_changed_at, updated_at, failure_*)
//  4. Inserts into project_state_transitions
//  5. Runs all registered TransitionHooks inside tx
func (s *Service) TransitionTx(ctx context.Context, tx pgx.Tx, req TransitionRequest) (Transition, error) {
	if !IsValidState(req.To) {
		return Transition{}, fmt.Errorf("invalid target state %q", req.To)
	}
	if req.Actor == "" {
		return Transition{}, errors.New("project: transition actor is required")
	}

	var failureCode *string
	var failureMsg *string
	reason := req.Reason
	var failure *Failure
	if req.To == StateFailed {
		if req.Failure == nil || !failureCodePattern.MatchString(req.Failure.Code) {
			return Transition{}, fmt.Errorf("%w: failed transition requires a lowercase_underscore failure code", ErrInvalidFailure)
		}
		code := req.Failure.Code
		msg := truncateRunes(req.Failure.Message, maxFailureMessageRunes)
		failureCode = &code
		failureMsg = &msg
		failure = &Failure{Code: code, Message: msg}
		if reason == "" {
			reason = code
		}
	} else if req.Failure != nil {
		return Transition{}, fmt.Errorf("%w: failure details are only allowed when transitioning to failed", ErrInvalidFailure)
	}

	current, err := s.LockState(ctx, tx, req.ProjectID)
	if err != nil {
		return Transition{}, err
	}

	if len(req.From) > 0 && !slices.Contains(req.From, current) {
		return Transition{}, &ErrInvalidState{Current: current}
	}
	if !CanTransition(current, req.To) {
		return Transition{}, &ErrInvalidState{Current: current}
	}

	now := s.now().UTC().Truncate(time.Microsecond)

	if _, err = tx.Exec(ctx, `
		UPDATE projects
		SET state = $2,
		    state_changed_at = $3,
		    updated_at = $3,
		    failure_code = $4,
		    failure_message = $5
		WHERE id = $1`,
		req.ProjectID, string(req.To), now, failureCode, failureMsg,
	); err != nil {
		return Transition{}, fmt.Errorf("update project state: %w", err)
	}

	var trID int64
	err = tx.QueryRow(ctx, `
		INSERT INTO project_state_transitions (project_id, from_state, to_state, actor, at)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id`,
		req.ProjectID, string(current), string(req.To), req.Actor, now,
	).Scan(&trID)
	if err != nil {
		return Transition{}, fmt.Errorf("insert state transition: %w", err)
	}

	fromCopy := current
	tr := Transition{
		ID:        trID,
		ProjectID: req.ProjectID,
		From:      &fromCopy,
		To:        req.To,
		At:        Timestamp(now),
		Actor:     req.Actor,
		Reason:    reason,
		Failure:   failure,
	}

	for _, hook := range s.hooks {
		if err := hook.OnTransition(ctx, tx, tr); err != nil {
			return Transition{}, err
		}
	}

	return tr, nil
}

// Cancel transitions a non-terminal project to cancelled and notifies JobCanceller
// via db.AfterCommit once the transaction commits.
func (s *Service) Cancel(ctx context.Context, projectID uuid.UUID, actor string) (*Project, error) {
	var updated *Project
	err := db.WithTx(ctx, s.pool, func(txCtx context.Context, tx pgx.Tx) error {
		if _, err := s.TransitionTx(txCtx, tx, TransitionRequest{
			ProjectID: projectID,
			From:      NonTerminalStates,
			To:        StateCancelled,
			Actor:     actor,
			Reason:    CancelReason,
		}); err != nil {
			return err
		}

		if s.canceller != nil {
			if err := db.AfterCommit(txCtx, func() {
				s.canceller.CancelProject(projectID)
			}); err != nil {
				return err
			}
		}

		var err error
		updated, err = s.repo.GetTx(txCtx, tx, projectID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// CreateTx inserts a project in state created, records its initial transition,
// runs registered TransitionHooks, and invokes commitFn inside tx.
func (s *Service) CreateTx(ctx context.Context, tx pgx.Tx, meta Metadata, actor string, commitFn func(ctx context.Context, tx pgx.Tx, projectID uuid.UUID) error) (*Project, error) {
	now := s.now().UTC().Truncate(time.Microsecond)
	id := uuid.New()

	allowedDomains := meta.AllowedAPIDomains
	if allowedDomains == nil {
		allowedDomains = []string{}
	}
	internalCIDRs := meta.AllowedInternalCIDRs
	if internalCIDRs == nil {
		internalCIDRs = []string{}
	}

	p := &Project{
		ID:                    id,
		Name:                  meta.Name,
		StartURL:              meta.StartURL,
		AllowedAPIDomains:     allowedDomains,
		AllowedInternalCIDRs:  internalCIDRs,
		RateLimitRPS:          meta.RateLimitRPS,
		MaxConcurrency:        meta.MaxConcurrency,
		RequestTimeoutSeconds: meta.RequestTimeoutSeconds,
		State:                 StateCreated,
		CreatedBy:             actor,
		CreatedAt:             Timestamp(now),
		UpdatedAt:             Timestamp(now),
		StateChangedAt:        Timestamp(now),
	}

	tr, err := s.repo.InsertTx(ctx, tx, p)
	if err != nil {
		return nil, err
	}
	p.Transitions = []Transition{tr}

	for _, hook := range s.hooks {
		if err := hook.OnTransition(ctx, tx, tr); err != nil {
			return nil, err
		}
	}

	if commitFn != nil {
		if err := commitFn(ctx, tx, id); err != nil {
			return nil, err
		}
	}

	return p, nil
}

func truncateRunes(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i]
		}
		count++
	}
	return s
}
