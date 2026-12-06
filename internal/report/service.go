package report

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/project"
)

// ErrReportInProgress indicates another report generation is already running for the project.
var ErrReportInProgress = errors.New("report: generation already in progress")

// ErrInvalidState indicates the project's state does not allow report generation.
type ErrInvalidState struct {
	Current project.State
}

func (e *ErrInvalidState) Error() string {
	return fmt.Sprintf("report generation is not allowed in project state %q", e.Current)
}

// ProjectService defines the project lifecycle operations needed by Service.
type ProjectService interface {
	Get(ctx context.Context, id uuid.UUID) (*project.Project, error)
	LockState(ctx context.Context, tx pgx.Tx, projectID uuid.UUID) (project.State, error)
	TransitionTx(ctx context.Context, tx pgx.Tx, req project.TransitionRequest) (project.Transition, error)
}

// GenerateResult is returned by Service.Generate on success.
type GenerateResult struct {
	ProjectID   uuid.UUID         `json:"project_id"`
	Generation  int               `json:"generation"`
	GeneratedAt project.Timestamp `json:"generated_at"`
	GeneratedBy string            `json:"generated_by"`
	State       project.State     `json:"state"`
	Formats     []Format          `json:"formats"`
	Counts      Counts            `json:"counts"`
}

// ServiceDeps holds all collaborators required by Service.
type ServiceDeps struct {
	Pool      *pgxpool.Pool
	Projects  ProjectService
	Collector *Collector
	Store     *Store
	LLM       llm.Gateway
	Config    config.Report
	Logger    *slog.Logger
	Clock     func() time.Time
}

// Service orchestrates synchronous report generation with per-project exclusion,
// rollback compensation for blobs, and atomic reporting->done transition.
type Service struct {
	pool      *pgxpool.Pool
	projects  ProjectService
	collector *Collector
	store     *Store
	llm       llm.Gateway
	cfg       config.Report
	logger    *slog.Logger
	now       func() time.Time

	mu         sync.Mutex
	inProgress map[uuid.UUID]struct{}

	// beforeCommit is an optional test hook invoked after blobs are written and
	// before the commit transaction starts.
	beforeCommit func(ctx context.Context)
}

// NewService constructs a Service.
func NewService(deps ServiceDeps) *Service {
	clock := deps.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		pool:       deps.Pool,
		projects:   deps.Projects,
		collector:  deps.Collector,
		store:      deps.Store,
		llm:        deps.LLM,
		cfg:        deps.Config,
		logger:     logger,
		now:        clock,
		inProgress: make(map[uuid.UUID]struct{}),
	}
}

func (s *Service) tryLockProject(projectID uuid.UUID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, busy := s.inProgress[projectID]; busy {
		return false
	}
	s.inProgress[projectID] = struct{}{}
	return true
}

func (s *Service) unlockProject(projectID uuid.UUID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.inProgress, projectID)
}

func isReportableState(st project.State) bool {
	return st == project.StateReporting || st == project.StateDone
}

// Generate creates a new immutable report generation for projectID in the
// requested formats (defaults to all 3 formats when empty). If the project is
// in state reporting, it atomically transitions to done; in state done it
// regenerates without adding a state transition. Failures never change state
// and leave no persisted blobs or metadata.
func (s *Service) Generate(ctx context.Context, projectID uuid.UUID, operatorID string, formats []Format) (*GenerateResult, error) {
	if len(formats) == 0 {
		formats = AllFormats()
	}

	// 1. Pre-check project existence and state.
	proj, err := s.projects.Get(ctx, projectID)
	if err != nil {
		return nil, err
	}
	if !isReportableState(proj.State) {
		return nil, &ErrInvalidState{Current: proj.State}
	}

	// 2. Acquire per-project in-process try-lock.
	if !s.tryLockProject(projectID) {
		return nil, ErrReportInProgress
	}
	defer s.unlockProject(projectID)

	// Re-fetch project inside the lock to ensure fresh transitions/state.
	proj, err = s.projects.Get(ctx, projectID)
	if err != nil {
		return nil, err
	}
	if !isReportableState(proj.State) {
		return nil, &ErrInvalidState{Current: proj.State}
	}

	// 3. Determine generation number, timestamp, and report UUID.
	generation, err := s.store.NextGeneration(ctx, projectID)
	if err != nil {
		return nil, err
	}
	generatedAt := s.now().UTC()
	reportID := uuid.New()

	// 4. Collect -> EnrichRemediation -> Render.
	doc, masker, err := s.collector.Collect(ctx, CollectParams{
		Project:     proj,
		Generation:  generation,
		GeneratedAt: generatedAt,
		GeneratedBy: operatorID,
	})
	if err != nil {
		return nil, err
	}

	EnrichRemediation(ctx, s.llm, projectID, doc.Findings, masker, s.cfg)

	rendered := make(map[Format][]byte, len(formats))
	for _, f := range formats {
		body, renderErr := Render(doc, f)
		if renderErr != nil {
			return nil, renderErr
		}
		rendered[f] = body
	}

	// 5. Encrypt and store blobs; clean up already-stored blobs if any step fails.
	artifacts := make([]ArtifactRecord, 0, len(formats))
	uploadedKeys := make([]string, 0, len(formats))
	cleanupBlobs := func() {
		bgCtx := context.WithoutCancel(ctx)
		for _, k := range uploadedKeys {
			if delErr := s.store.DeleteBlob(bgCtx, k); delErr != nil {
				s.logger.Warn("failed to delete uncommitted report blob during rollback",
					"blob_key", k, "error", delErr)
			}
		}
	}

	for _, f := range formats {
		art, putErr := s.store.PutArtifact(ctx, projectID, reportID, f, rendered[f])
		if putErr != nil {
			cleanupBlobs()
			return nil, putErr
		}
		artifacts = append(artifacts, art)
		uploadedKeys = append(uploadedKeys, art.BlobKey)
	}

	if s.beforeCommit != nil {
		s.beforeCommit(ctx)
	}

	// 6. Commit metadata + optional reporting->done transition in one transaction.
	genRecord := GenerationRecord{
		ProjectID:     projectID,
		Generation:    generation,
		ReportID:      reportID,
		GeneratedAt:   generatedAt,
		GeneratedBy:   operatorID,
		SchemaVersion: doc.SchemaVersion,
		Counts:        doc.Summary.Counts(),
	}

	var finalState project.State
	rollbackRegistered := false
	txErr := db.WithTx(ctx, s.pool, func(txCtx context.Context, tx pgx.Tx) error {
		if regErr := db.OnRollback(txCtx, cleanupBlobs); regErr != nil {
			return regErr
		}
		rollbackRegistered = true

		state, lockErr := s.projects.LockState(txCtx, tx, projectID)
		if lockErr != nil {
			return lockErr
		}
		if !isReportableState(state) {
			return &ErrInvalidState{Current: state}
		}

		if insErr := s.store.InsertGenerationTx(txCtx, tx, genRecord, artifacts); insErr != nil {
			return insErr
		}

		if state == project.StateReporting {
			if _, trErr := s.projects.TransitionTx(txCtx, tx, project.TransitionRequest{
				ProjectID: projectID,
				From:      []project.State{project.StateReporting},
				To:        project.StateDone,
				Actor:     operatorID,
			}); trErr != nil {
				var invState *project.ErrInvalidState
				if errors.As(trErr, &invState) {
					return &ErrInvalidState{Current: invState.Current}
				}
				return trErr
			}
			finalState = project.StateDone
		} else {
			finalState = project.StateDone
		}
		return nil
	})
	if txErr != nil {
		if !rollbackRegistered {
			cleanupBlobs()
		}
		return nil, txErr
	}

	return &GenerateResult{
		ProjectID:   projectID,
		Generation:  generation,
		GeneratedAt: project.Timestamp(generatedAt),
		GeneratedBy: operatorID,
		State:       finalState,
		Formats:     formats,
		Counts:      genRecord.Counts,
	}, nil
}

// GetLatest retrieves and verifies the latest report generation in the requested format.
func (s *Service) GetLatest(ctx context.Context, projectID uuid.UUID, format Format) (*RetrievedArtifact, error) {
	if _, err := s.projects.Get(ctx, projectID); err != nil {
		return nil, err
	}
	return s.store.GetLatestArtifact(ctx, projectID, format)
}
