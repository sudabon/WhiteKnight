package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/db"
	"github.com/sudabon/whiteknight/internal/project"
)

const (
	defaultPollInterval   = 1 * time.Second
	defaultConcurrency    = 2
	dbFinalizeTimeout     = 15 * time.Second
	interruptedCode       = "interrupted"
	interruptedMessage    = "processing was interrupted by engine restart"
	internalErrorCode     = "internal_error"
	internalErrorMessage  = "internal server error"
	maxJobErrorMessageLen = 1000
)

// Status represents the lifecycle state of a job row in PostgreSQL.
type Status string

const (
	StatusQueued      Status = "queued"
	StatusRunning     Status = "running"
	StatusSucceeded   Status = "succeeded"
	StatusFailed      Status = "failed"
	StatusCancelled   Status = "cancelled"
	StatusInterrupted Status = "interrupted"
)

// Job is passed to a registered Handler when a worker claims a job.
type Job struct {
	ID        uuid.UUID
	ProjectID uuid.UUID
	Kind      string
	Payload   json.RawMessage
	Status    Status
	CreatedAt time.Time
}

// Handler executes a background job for a project.
type Handler func(ctx context.Context, j Job) error

// Failure is an expected domain failure returned by a Handler. The runner records
// Code and Message on the job and transitions the project to failed with actor "system".
type Failure struct {
	Code    string
	Message string
}

// Error implements the error interface.
func (f Failure) Error() string {
	return fmt.Sprintf("%s: %s", f.Code, f.Message)
}

// RunnerOption customizes a Runner.
type RunnerOption func(*Runner)

// WithConcurrency sets the number of worker goroutines.
func WithConcurrency(n int) RunnerOption {
	return func(r *Runner) {
		if n > 0 {
			r.concurrency = n
		}
	}
}

// WithPollInterval overrides the fallback polling interval (default 1s).
func WithPollInterval(d time.Duration) RunnerOption {
	return func(r *Runner) {
		if d > 0 {
			r.pollInterval = d
		}
	}
}

// WithLogger sets the structured logger used for job diagnostics.
func WithLogger(logger *slog.Logger) RunnerOption {
	return func(r *Runner) {
		if logger != nil {
			r.logger = logger
		}
	}
}

// WithClock overrides the clock used for job timestamps.
func WithClock(fn func() time.Time) RunnerOption {
	return func(r *Runner) {
		if fn != nil {
			r.now = fn
		}
	}
}

// Runner manages in-process worker goroutines backed by the PostgreSQL jobs table.
type Runner struct {
	pool         *pgxpool.Pool
	projects     *project.Service
	logger       *slog.Logger
	concurrency  int
	pollInterval time.Duration
	now          func() time.Time

	handlersMu sync.RWMutex
	handlers   map[string]Handler

	activeMu sync.Mutex
	active   map[uuid.UUID]context.CancelFunc

	notifyCh chan struct{}

	startMu      sync.Mutex
	started      bool
	shuttingDown atomic.Bool
	rootCtx      context.Context
	rootCancel   context.CancelFunc
	wg           sync.WaitGroup
}

// NewRunner creates a Runner for pool and projects.
func NewRunner(pool *pgxpool.Pool, projects *project.Service, opts ...RunnerOption) *Runner {
	r := &Runner{
		pool:         pool,
		projects:     projects,
		logger:       slog.Default(),
		concurrency:  defaultConcurrency,
		pollInterval: defaultPollInterval,
		now:          func() time.Time { return time.Now().UTC() },
		handlers:     make(map[string]Handler),
		active:       make(map[uuid.UUID]context.CancelFunc),
		notifyCh:     make(chan struct{}, 1),
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// Register binds a Handler to a job kind.
func (r *Runner) Register(kind string, h Handler) {
	if kind == "" {
		panic("jobs: empty job kind")
	}
	if h == nil {
		panic("jobs: nil handler")
	}
	r.handlersMu.Lock()
	r.handlers[kind] = h
	r.handlersMu.Unlock()
}

// Enqueue inserts a queued job inside the caller's transaction tx and wakes workers
// via db.AfterCommit when the transaction commits.
func (r *Runner) Enqueue(ctx context.Context, tx pgx.Tx, projectID uuid.UUID, kind string, payload any) (uuid.UUID, error) {
	if kind == "" {
		return uuid.Nil, errors.New("jobs: kind is required")
	}

	rawPayload, err := encodePayload(payload)
	if err != nil {
		return uuid.Nil, fmt.Errorf("jobs: encode payload: %w", err)
	}

	jobID := uuid.New()
	now := r.now().UTC().Truncate(time.Microsecond)

	_, err = tx.Exec(ctx, `
		INSERT INTO jobs (id, project_id, kind, payload, status, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		jobID, projectID, kind, rawPayload, string(StatusQueued), now,
	)
	if err != nil {
		return uuid.Nil, fmt.Errorf("jobs: enqueue: %w", err)
	}

	// Register post-commit worker wakeup if running inside db.WithTx.
	if err := db.AfterCommit(ctx, r.notify); err != nil && !errors.Is(err, db.ErrNotInTx) {
		return uuid.Nil, err
	}

	return jobID, nil
}

// Recover transitions any incomplete (queued or running) jobs left from a previous
// engine run to interrupted and transitions their projects to failed/interrupted.
// Must be called on startup before starting HTTP serving or worker goroutines.
func (r *Runner) Recover(ctx context.Context) error {
	rows, err := r.pool.Query(ctx, `
		SELECT id, project_id
		FROM jobs
		WHERE status IN ('queued', 'running')
		ORDER BY created_at ASC`)
	if err != nil {
		return fmt.Errorf("jobs: query incomplete jobs: %w", err)
	}

	type incompleteJob struct {
		id        uuid.UUID
		projectID uuid.UUID
	}
	var pending []incompleteJob
	for rows.Next() {
		var item incompleteJob
		if err := rows.Scan(&item.id, &item.projectID); err != nil {
			rows.Close()
			return fmt.Errorf("jobs: scan incomplete job: %w", err)
		}
		pending = append(pending, item)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("jobs: iterate incomplete jobs: %w", err)
	}

	now := r.now().UTC().Truncate(time.Microsecond)
	for _, item := range pending {
		err := db.WithTx(ctx, r.pool, func(txCtx context.Context, tx pgx.Tx) error {
			if _, err := tx.Exec(txCtx, `
				UPDATE jobs
				SET status = $2,
				    error_code = $3,
				    error_message = $4,
				    finished_at = $5
				WHERE id = $1 AND status IN ('queued', 'running')`,
				item.id, string(StatusInterrupted), interruptedCode, interruptedMessage, now,
			); err != nil {
				return fmt.Errorf("jobs: mark job interrupted: %w", err)
			}

			_, trErr := r.projects.TransitionTx(txCtx, tx, project.TransitionRequest{
				ProjectID: item.projectID,
				To:        project.StateFailed,
				Actor:     project.SystemActor,
				Failure: &project.Failure{
					Code:    interruptedCode,
					Message: interruptedMessage,
				},
			})
			if trErr != nil {
				var invErr *project.ErrInvalidState
				if errors.As(trErr, &invErr) {
					// Project is already terminal (e.g. cancelled); keep job interrupted.
					return nil
				}
				return trErr
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("jobs: recover job %s: %w", item.id, err)
		}
	}

	return nil
}

// Start launches the worker goroutines. Safe to call once.
func (r *Runner) Start(ctx context.Context) {
	r.startMu.Lock()
	defer r.startMu.Unlock()
	if r.started {
		return
	}
	r.started = true
	r.shuttingDown.Store(false)
	r.rootCtx, r.rootCancel = context.WithCancel(ctx)

	for range r.concurrency {
		r.wg.Add(1)
		go r.workerLoop()
	}
}

// Shutdown cancels the root worker context and waits up to timeout for running
// handlers to exit. Jobs interrupted by shutdown are intentionally left in status
// "running" so startup Recover marks them interrupted on next boot.
func (r *Runner) Shutdown(timeout time.Duration) error {
	r.startMu.Lock()
	started := r.started
	cancel := r.rootCancel
	r.startMu.Unlock()

	if !started {
		return nil
	}

	r.shuttingDown.Store(true)
	if cancel != nil {
		cancel()
	}

	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-done:
		return nil
	case <-timer.C:
		return context.DeadlineExceeded
	}
}

// CancelProject cancels the context of any currently running job for projectID.
// Implements project.JobCanceller.
func (r *Runner) CancelProject(projectID uuid.UUID) {
	r.activeMu.Lock()
	cancel, ok := r.active[projectID]
	r.activeMu.Unlock()
	if ok && cancel != nil {
		cancel()
	}
}

func (r *Runner) notify() {
	select {
	case r.notifyCh <- struct{}{}:
	default:
	}
}

func (r *Runner) workerLoop() {
	defer r.wg.Done()

	ticker := time.NewTicker(r.pollInterval)
	defer ticker.Stop()

	for {
		if r.rootCtx.Err() != nil {
			return
		}

		for {
			if r.rootCtx.Err() != nil {
				return
			}
			job, progress, err := r.claimNext(r.rootCtx)
			if err != nil {
				if r.rootCtx.Err() != nil {
					return
				}
				r.logger.Error("failed to claim job", "error", err)
				break
			}
			if job != nil {
				r.executeJob(*job)
				continue
			}
			if !progress {
				break
			}
		}

		select {
		case <-r.rootCtx.Done():
			return
		case <-r.notifyCh:
		case <-ticker.C:
		}
	}
}

func (r *Runner) claimNext(ctx context.Context) (*Job, bool, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return nil, false, err
	}
	defer func() {
		_ = tx.Rollback(context.WithoutCancel(ctx))
	}()

	var (
		j        Job
		pState   string
		rawBytes []byte
	)
	err = tx.QueryRow(ctx, `
		SELECT j.id, j.project_id, j.kind, j.payload, j.created_at, p.state
		FROM jobs j
		JOIN projects p ON p.id = j.project_id
		WHERE j.status = 'queued'
		ORDER BY j.created_at ASC
		FOR UPDATE OF j SKIP LOCKED
		LIMIT 1`,
	).Scan(&j.ID, &j.ProjectID, &j.Kind, &rawBytes, &j.CreatedAt, &pState)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, err
	}

	now := r.now().UTC().Truncate(time.Microsecond)

	if project.State(pState).IsTerminal() {
		if _, err := tx.Exec(ctx, `
			UPDATE jobs
			SET status = $2, finished_at = $3
			WHERE id = $1`,
			j.ID, string(StatusCancelled), now,
		); err != nil {
			return nil, false, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, false, err
		}
		return nil, true, nil
	}

	if _, err := tx.Exec(ctx, `
		UPDATE jobs
		SET status = $2, started_at = $3
		WHERE id = $1`,
		j.ID, string(StatusRunning), now,
	); err != nil {
		return nil, false, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, false, err
	}

	j.Payload = json.RawMessage(rawBytes)
	j.Status = StatusRunning
	return &j, true, nil
}

func (r *Runner) executeJob(job Job) {
	jobCtx, jobCancel := context.WithCancel(r.rootCtx)

	r.activeMu.Lock()
	r.active[job.ProjectID] = jobCancel
	r.activeMu.Unlock()

	defer func() {
		r.activeMu.Lock()
		delete(r.active, job.ProjectID)
		r.activeMu.Unlock()
		jobCancel()
	}()

	r.handlersMu.RLock()
	handler, ok := r.handlers[job.Kind]
	r.handlersMu.RUnlock()

	var (
		handlerErr error
		panicked   bool
		panicVal   any
		panicStack string
	)

	if !ok {
		handlerErr = fmt.Errorf("no handler registered for job kind %q", job.Kind)
	} else {
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					panicked = true
					panicVal = rec
					panicStack = string(debug.Stack())
				}
			}()
			handlerErr = handler(jobCtx, job)
		}()
	}

	// On graceful shutdown, leave the job in "running" so startup recovery marks it interrupted.
	if r.shuttingDown.Load() || r.rootCtx.Err() != nil {
		return
	}

	dbCtx, dbCancel := context.WithTimeout(context.WithoutCancel(r.rootCtx), dbFinalizeTimeout)
	defer dbCancel()
	now := r.now().UTC().Truncate(time.Microsecond)

	if !panicked && handlerErr == nil {
		if _, err := r.pool.Exec(dbCtx, `
			UPDATE jobs
			SET status = $2, finished_at = $3
			WHERE id = $1`,
			job.ID, string(StatusSucceeded), now,
		); err != nil {
			r.logger.Error("failed to mark job succeeded", "job_id", job.ID, "project_id", job.ProjectID, "error", err)
		}
		return
	}

	var failCode, failMsg string
	if panicked {
		r.logger.Error("job handler panicked",
			"job_id", job.ID,
			"project_id", job.ProjectID,
			"kind", job.Kind,
			"panic", panicVal,
			"stack", panicStack,
		)
		failCode = internalErrorCode
		failMsg = internalErrorMessage
	} else if f, isFailure := extractFailure(handlerErr); isFailure {
		failCode = f.Code
		failMsg = f.Message
	} else {
		r.logger.Error("job handler returned unexpected error",
			"job_id", job.ID,
			"project_id", job.ProjectID,
			"kind", job.Kind,
			"error", handlerErr,
		)
		failCode = internalErrorCode
		failMsg = internalErrorMessage
	}

	_, trErr := r.projects.Transition(dbCtx, project.TransitionRequest{
		ProjectID: job.ProjectID,
		To:        project.StateFailed,
		Actor:     project.SystemActor,
		Failure: &project.Failure{
			Code:    failCode,
			Message: failMsg,
		},
	})
	if trErr != nil {
		var invErr *project.ErrInvalidState
		if errors.As(trErr, &invErr) {
			// Project is already terminal (e.g. cancelled while job was running).
			if _, err := r.pool.Exec(dbCtx, `
				UPDATE jobs
				SET status = $2, finished_at = $3
				WHERE id = $1`,
				job.ID, string(StatusCancelled), now,
			); err != nil {
				r.logger.Error("failed to mark job cancelled", "job_id", job.ID, "error", err)
			}
			return
		}
		r.logger.Error("failed to transition project to failed after job error",
			"job_id", job.ID,
			"project_id", job.ProjectID,
			"error", trErr,
		)
	}

	if runes := []rune(failMsg); len(runes) > maxJobErrorMessageLen {
		failMsg = string(runes[:maxJobErrorMessageLen])
	}
	if _, err := r.pool.Exec(dbCtx, `
		UPDATE jobs
		SET status = $2, error_code = $3, error_message = $4, finished_at = $5
		WHERE id = $1`,
		job.ID, string(StatusFailed), failCode, failMsg, now,
	); err != nil {
		r.logger.Error("failed to mark job failed", "job_id", job.ID, "error", err)
	}
}

func extractFailure(err error) (Failure, bool) {
	var f Failure
	if errors.As(err, &f) {
		return f, true
	}
	var fp *Failure
	if errors.As(err, &fp) && fp != nil {
		return *fp, true
	}
	return Failure{}, false
}

func encodePayload(payload any) ([]byte, error) {
	if payload == nil {
		return []byte("{}"), nil
	}
	if raw, ok := payload.(json.RawMessage); ok {
		if len(raw) == 0 {
			return []byte("{}"), nil
		}
		return raw, nil
	}
	return json.Marshal(payload)
}
