package authctx

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/apierr"
	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/crypto"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/project"
)

var (
	// ErrNotFound indicates the requested authentication context does not exist
	// (or has been deleted).
	ErrNotFound = errors.New("authctx: authentication context not found")

	// ErrProjectNotFound indicates the target project does not exist.
	// It wraps project.ErrNotFound so callers checking either sentinel match.
	ErrProjectNotFound = fmt.Errorf("%w: authctx", project.ErrNotFound)

	// ErrAlreadyExists indicates an active authentication context with the same
	// case-insensitive name already exists in the project.
	ErrAlreadyExists = errors.New("authctx: authentication context already exists")
)

// ErrInvalidState indicates the project's current state does not allow
// modifying authentication contexts (only created and awaiting_approval allow changes).
type ErrInvalidState struct {
	Current project.State
}

func (e *ErrInvalidState) Error() string {
	return fmt.Sprintf("cannot modify auth contexts while project is in state %q", e.Current)
}

// ProjectLocker acquires a FOR UPDATE lock on a project row and returns its state.
// *project.Service satisfies this interface.
type ProjectLocker interface {
	LockState(ctx context.Context, tx pgx.Tx, projectID uuid.UUID) (project.State, error)
}

// Auditor records auth_context_change audit events inside the caller's transaction.
// *audit.Recorder satisfies this interface.
type Auditor interface {
	RecordAuthContextChange(ctx context.Context, q audit.DBTX, in audit.AuthContextChangeInput) (uuid.UUID, error)
}

// ChangeEvent describes an auth context mutation delivered to ChangeHooks inside
// the same database transaction.
type ChangeEvent struct {
	ProjectID    uuid.UUID
	Op           string // "created" | "deleted"
	OperatorID   string
	Name         string
	Kind         string
	ProjectState project.State
}

// ChangeHook is invoked inside the same database transaction after every auth
// context creation or deletion and its audit record. Returning an error rolls
// back the entire transaction.
type ChangeHook interface {
	OnAuthContextChange(ctx context.Context, tx pgx.Tx, ev ChangeEvent) error
}

// ChangeHookFunc adapts a function to ChangeHook.
type ChangeHookFunc func(ctx context.Context, tx pgx.Tx, ev ChangeEvent) error

// OnAuthContextChange calls f(ctx, tx, ev).
func (f ChangeHookFunc) OnAuthContextChange(ctx context.Context, tx pgx.Tx, ev ChangeEvent) error {
	return f(ctx, tx, ev)
}

// PlanningInfo provides non-secret authentication context metadata and display
// previews for verification planning and dry-run rendering.
type PlanningInfo struct {
	Info    checks.AuthContextInfo
	Preview []HeaderPreview
}

// ServiceOption customizes a Service.
type ServiceOption func(*Service)

// WithClock overrides the clock used for created_at and deleted_at timestamps.
func WithClock(fn func() time.Time) ServiceOption {
	return func(s *Service) {
		if fn != nil {
			s.now = fn
		}
	}
}

// WithLogger sets the structured logger used by Service.
func WithLogger(logger *slog.Logger) ServiceOption {
	return func(s *Service) {
		if logger != nil {
			s.logger = logger
		}
	}
}

// Service manages project authentication contexts, enforces project state locks,
// records audit events, notifies ChangeHooks, supplies secrets to mask.Masker,
// and builds request-time credential harnesses.
type Service struct {
	pool     *pgxpool.Pool
	repo     *Repository
	projects ProjectLocker
	auditor  Auditor
	now      func() time.Time
	logger   *slog.Logger
	hooks    []ChangeHook
}

// Ensure *Service implements mask.SecretSource.
var _ mask.SecretSource = (*Service)(nil)

// NewService constructs an authctx Service.
func NewService(
	pool *pgxpool.Pool,
	envelope *crypto.Envelope,
	projects ProjectLocker,
	auditor Auditor,
	opts ...ServiceOption,
) *Service {
	s := &Service{
		pool:     pool,
		repo:     NewRepository(envelope),
		projects: projects,
		auditor:  auditor,
		now:      func() time.Time { return time.Now().UTC() },
		logger:   slog.New(slog.DiscardHandler),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// SetAuditor attaches an Auditor after construction to break startup wiring cycles
// (Service -> mask.Masker -> audit.Recorder -> Service). Must be called before serving.
func (s *Service) SetAuditor(a Auditor) {
	s.auditor = a
}

// RegisterChangeHook appends h to the list of hooks invoked in registration order
// inside the mutation transaction. Must be called at startup before serving HTTP.
func (s *Service) RegisterChangeHook(h ChangeHook) {
	if h != nil {
		s.hooks = append(s.hooks, h)
	}
}

// Repository returns the underlying Repository.
func (s *Service) Repository() *Repository {
	return s.repo
}

// lockModifiableState locks the project row via ProjectLocker.LockState and
// verifies that its current state permits auth context modifications.
func (s *Service) lockModifiableState(ctx context.Context, tx pgx.Tx, projectID uuid.UUID) (project.State, error) {
	if s.projects == nil {
		return "", errors.New("authctx: project locker is not configured")
	}
	state, err := s.projects.LockState(ctx, tx, projectID)
	if err != nil {
		if errors.Is(err, project.ErrNotFound) {
			return "", ErrProjectNotFound
		}
		return "", fmt.Errorf("authctx: lock project state: %w", err)
	}
	if state != project.StateCreated && state != project.StateAwaitingApproval {
		return state, &ErrInvalidState{Current: state}
	}
	return state, nil
}

// Register validates input and registers a new authentication context for projectID.
// Project existence (404) and state (409) are checked before input validation errors (422).
func (s *Service) Register(ctx context.Context, projectID uuid.UUID, operatorID string, input RegisterInput) (Context, error) {
	validated, valErr := ValidateRegisterInput(input)
	return s.RegisterParsed(ctx, projectID, operatorID, validated, valErr)
}

// RegisterParsed executes the transactional registration flow (design D4) using
// a pre-parsed RegisterInput and any parse/validation error collected before opening the Tx.
func (s *Service) RegisterParsed(
	ctx context.Context,
	projectID uuid.UUID,
	operatorID string,
	input RegisterInput,
	parseErr error,
) (Context, error) {
	if operatorID == "" {
		return Context{}, errors.New("authctx: operator id is required")
	}

	var created Context
	err := db.WithTx(ctx, s.pool, func(txCtx context.Context, tx pgx.Tx) error {
		// Step 2: Lock project row and check state (404 -> 409).
		state, err := s.lockModifiableState(txCtx, tx, projectID)
		if err != nil {
			return err
		}

		// Step 3: Return parse/validation errors collected in Step 1 (422).
		if parseErr != nil {
			return parseErr
		}

		// Step 4: Check active count limit (16), case-insensitive name conflict (409),
		// and duplicate credential (422 duplicate_credential).
		active, err := s.repo.ListActive(txCtx, tx, projectID)
		if err != nil {
			return err
		}
		if len(active) >= MaxActiveContexts {
			return apierr.InvalidRequest(
				"invalid auth context request",
				apierr.Detail{
					Field:  "auth_contexts",
					Reason: fmt.Sprintf("must not exceed %d active auth contexts per project", MaxActiveContexts),
				},
			)
		}
		for _, existing := range active {
			if strings.EqualFold(existing.Name, input.Name) {
				return ErrAlreadyExists
			}
		}

		existingSecrets, err := s.repo.ListActiveSecretsForTarget(
			txCtx, tx, projectID, input.Kind, input.HeaderName, input.CookieName,
		)
		if err != nil {
			return err
		}
		candidateBytes := input.Secret.Bytes()
		defer clear(candidateBytes)
		for _, es := range existingSecrets {
			eb := es.Bytes()
			matched := subtle.ConstantTimeCompare(eb, candidateBytes) == 1
			clear(eb)
			if matched {
				return apierr.InvalidRequest(
					"invalid auth context request",
					apierr.Detail{Field: "secret", Reason: "duplicate_credential"},
				)
			}
		}

		// Step 5: Generate ID, encrypt secret, and INSERT.
		now := s.now().UTC().Truncate(time.Microsecond)
		rec := Context{
			ID:             uuid.New(),
			ProjectID:      projectID,
			Name:           input.Name,
			Kind:           input.Kind,
			HeaderName:     input.HeaderName,
			CookieName:     input.CookieName,
			KnownObjectIDs: cloneKnownObjectIDs(input.KnownObjectIDs),
			CreatedBy:      operatorID,
			CreatedAt:      project.Timestamp(now),
		}
		if err := s.repo.Insert(txCtx, tx, rec, input.Secret); err != nil {
			return err
		}

		// Step 6: Record auth_context_change ("created") in the same Tx.
		if s.auditor == nil {
			return errors.New("authctx: auditor is not configured")
		}
		if _, err := s.auditor.RecordAuthContextChange(txCtx, tx, audit.AuthContextChangeInput{
			ProjectID:   projectID,
			Actor:       audit.Operator(operatorID),
			Operation:   audit.AuthContextCreated,
			ContextName: rec.Name,
			ContextKind: string(rec.Kind),
		}); err != nil {
			return err
		}

		// Step 7: Invoke registered ChangeHooks in registration order in the same Tx.
		ev := ChangeEvent{
			ProjectID:    projectID,
			Op:           string(audit.AuthContextCreated),
			OperatorID:   operatorID,
			Name:         rec.Name,
			Kind:         string(rec.Kind),
			ProjectState: state,
		}
		for _, h := range s.hooks {
			if err := h.OnAuthContextChange(txCtx, tx, ev); err != nil {
				return err
			}
		}

		created = rec
		return nil
	})
	if err != nil {
		return Context{}, err
	}
	return cloneContext(created), nil
}

// Delete soft-deletes the active authentication context with the exact given name.
// Precedence: missing project (404) -> invalid project state (409) -> reserved anonymous (422) -> missing name (404).
func (s *Service) Delete(ctx context.Context, projectID uuid.UUID, operatorID, name string) error {
	if operatorID == "" {
		return errors.New("authctx: operator id is required")
	}

	return db.WithTx(ctx, s.pool, func(txCtx context.Context, tx pgx.Tx) error {
		state, err := s.lockModifiableState(txCtx, tx, projectID)
		if err != nil {
			return err
		}

		if strings.EqualFold(name, AnonymousName) {
			return apierr.InvalidRequest(
				"invalid auth context request",
				apierr.Detail{Field: "name", Reason: "reserved name"},
			)
		}

		now := s.now().UTC().Truncate(time.Microsecond)
		deleted, err := s.repo.SoftDelete(txCtx, tx, projectID, name, operatorID, now)
		if err != nil {
			return err
		}

		if s.auditor == nil {
			return errors.New("authctx: auditor is not configured")
		}
		if _, err := s.auditor.RecordAuthContextChange(txCtx, tx, audit.AuthContextChangeInput{
			ProjectID:   projectID,
			Actor:       audit.Operator(operatorID),
			Operation:   audit.AuthContextDeleted,
			ContextName: deleted.Name,
			ContextKind: string(deleted.Kind),
		}); err != nil {
			return err
		}

		ev := ChangeEvent{
			ProjectID:    projectID,
			Op:           string(audit.AuthContextDeleted),
			OperatorID:   operatorID,
			Name:         deleted.Name,
			Kind:         string(deleted.Kind),
			ProjectState: state,
		}
		for _, h := range s.hooks {
			if err := h.OnAuthContextChange(txCtx, tx, ev); err != nil {
				return err
			}
		}
		return nil
	})
}

// List returns all active authentication contexts for projectID ordered by name
// ascending in byte order without taking a project row lock.
func (s *Service) List(ctx context.Context, projectID uuid.UUID) ([]Context, error) {
	exists, err := s.repo.ProjectExists(ctx, s.pool, projectID)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrProjectNotFound
	}
	return s.repo.ListActive(ctx, s.pool, projectID)
}

// Secrets implements mask.SecretSource. It returns the decrypted secret values
// of all authentication contexts ever registered for projectID, including
// soft-deleted rows. Any decryption failure returns an error (fail closed).
func (s *Service) Secrets(ctx context.Context, projectID uuid.UUID) ([]string, error) {
	secrets, err := s.repo.ListAllSecrets(ctx, s.pool, projectID)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(secrets))
	for _, sec := range secrets {
		b := sec.Bytes()
		out = append(out, string(b))
		clear(b)
	}
	return out, nil
}

// PlanningInfo reads active authentication contexts for projectID using q
// (which may be a pgx.Tx inside a ChangeHook or *pgxpool.Pool) without decrypting
// secrets, returning deterministic checks.AuthContextInfo and display previews
// ordered by name ascending in byte order.
func (s *Service) PlanningInfo(ctx context.Context, q DBTX, projectID uuid.UUID) ([]PlanningInfo, error) {
	if q == nil {
		q = s.pool
	}
	active, err := s.repo.ListActive(ctx, q, projectID)
	if err != nil {
		return nil, err
	}
	out := make([]PlanningInfo, 0, len(active))
	for _, c := range active {
		out = append(out, PlanningInfo{
			Info: checks.AuthContextInfo{
				Name:              c.Name,
				CredentialHeaders: CredentialHeaders(c.Kind, c.HeaderName),
				KnownObjectIDs:    cloneKnownObjectIDs(c.KnownObjectIDs),
			},
			Preview: Preview(c.Kind, c.Name, c.HeaderName, c.CookieName),
		})
	}
	return out, nil
}
