package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/sudabon/whiteknight/internal/approval"
	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/jobs"
	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/plan"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/static"
	"github.com/sudabon/whiteknight/internal/transport"
)

type verifyJobPayload struct {
	RunID uuid.UUID `json:"run_id"`
}

// JobDeps holds all runtime dependencies for the dynamic verification job worker.
type JobDeps struct {
	Pool             *pgxpool.Pool
	Projects         *project.Service
	StaticRepo       *static.Repository
	AuthContexts     *authctx.Service
	Gate             *transport.Gate
	Recorder         *audit.Recorder
	Registry         *checks.Registry
	Repo             *Repository
	LLM              llm.Gateway
	Masker           *mask.Masker
	CandidateTimeout time.Duration
	GracePeriod      time.Duration
	Logger           *slog.Logger
	Now              func() time.Time
}

// Job executes background "verify" jobs registered on jobs.Runner.
type Job struct {
	pool             *pgxpool.Pool
	projects         *project.Service
	staticRepo       *static.Repository
	authContexts     *authctx.Service
	gate             *transport.Gate
	recorder         *audit.Recorder
	registry         *checks.Registry
	repo             *Repository
	llm              llm.Gateway
	masker           *mask.Masker
	candidateTimeout time.Duration
	gracePeriod      time.Duration
	logger           *slog.Logger
	now              func() time.Time
}

// NewJob constructs a verification Job handler from deps.
func NewJob(deps JobDeps) *Job {
	timeout := deps.CandidateTimeout
	if timeout <= 0 {
		timeout = config.DefaultVerifyCandidateTimeout
	}
	grace := deps.GracePeriod
	if grace <= 0 {
		grace = VerifyGracePeriod
	}
	logger := deps.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	now := deps.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Job{
		pool:             deps.Pool,
		projects:         deps.Projects,
		staticRepo:       deps.StaticRepo,
		authContexts:     deps.AuthContexts,
		gate:             deps.Gate,
		recorder:         deps.Recorder,
		registry:         deps.Registry,
		repo:             deps.Repo,
		llm:              deps.LLM,
		masker:           deps.Masker,
		candidateTimeout: timeout,
		gracePeriod:      grace,
		logger:           logger,
		now:              now,
	}
}

type preparedCandidate struct {
	item Item
	ap   approval.ApprovedPlan
	env  *checks.TargetEnv
}

// HandleJob implements jobs.Handler for JobKindVerify.
func (w *Job) HandleJob(ctx context.Context, j jobs.Job) error {
	var payload verifyJobPayload
	if err := json.Unmarshal(j.Payload, &payload); err != nil || payload.RunID == uuid.Nil {
		return fmt.Errorf("verify: invalid job payload: %w", err)
	}

	run, items, err := w.repo.GetRunByID(ctx, payload.RunID)
	if err != nil {
		return err
	}
	if run.ProjectID != j.ProjectID {
		return fmt.Errorf("verify: run %s does not belong to project %s", run.ID, j.ProjectID)
	}

	// Step 1: Re-fetch approved plans and verify snapshot & recomputed hashes before any send.
	prepared, err := w.prepareCandidates(ctx, j.ProjectID, items)
	if err != nil {
		return err
	}

	// Step 2: Build Scope Gate sender and Auth Context Harness before any send.
	gateSender, err := w.gate.ForProject(ctx, j.ProjectID)
	if err != nil {
		return fmt.Errorf("verify: build scope gate sender: %w", err)
	}
	harness, err := w.authContexts.NewHarness(ctx, j.ProjectID, gateSender)
	if err != nil {
		w.logger.Warn("verify_credentials_unavailable", "project_id", j.ProjectID.String(), "error", err)
		return jobs.Failure{
			Code:    FailureCredentialsUnavailable,
			Message: "failed to load project authentication credentials",
		}
	}

	// Step 3: Execute candidates sequentially in candidate_id ascending order.
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()
	abort := NewAuditAbort(runCancel)

	for _, pc := range prepared {
		if abort.Aborted() {
			return jobs.Failure{
				Code:    FailureAuditUnavailable,
				Message: "audit trail recording failed during verification",
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}

		rec, stopErr := w.verifyCandidate(ctx, runCtx, run.ID, j.ProjectID, pc, harness, abort)
		if stopErr != nil {
			return stopErr
		}
		if abort.Aborted() {
			return jobs.Failure{
				Code:    FailureAuditUnavailable,
				Message: "audit trail recording failed during verification",
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}

		if rec.Verdict == checks.VerdictInconclusive && w.llm != nil {
			reasonCode := ""
			if rec.ReasonCode != nil {
				reasonCode = *rec.ReasonCode
			}
			rec.LLMNote = AnnotateInconclusive(runCtx, w.llm, w.masker, w.logger, j.ProjectID, AnnotateInput{
				Class:      string(rec.Class),
				EndpointID: rec.EndpointID,
				ReasonCode: reasonCode,
				Reasoning:  rec.Reasoning,
				Exchanges:  rec.Exchanges,
			})
			if abort.Aborted() {
				return jobs.Failure{
					Code:    FailureAuditUnavailable,
					Message: "audit trail recording failed during verification",
				}
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}

		saved, saveErr := w.repo.SaveFinding(runCtx, rec)
		if saveErr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			w.logger.Error("verify_finding_save_failed",
				"project_id", j.ProjectID.String(),
				"candidate_id", pc.item.CandidateID,
				"error", saveErr,
			)
			return jobs.Failure{
				Code:    FailurePersistFailed,
				Message: "failed to persist verification finding",
			}
		}
		if !saved {
			// Project left verifying (e.g. cancelled) before commit; stop without further writes.
			return context.Canceled
		}
	}

	if abort.Aborted() {
		return jobs.Failure{
			Code:    FailureAuditUnavailable,
			Message: "audit trail recording failed during verification",
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}

	// Step 4: Mark run finished and transition verifying -> reporting.
	if err := w.repo.MarkRunFinished(ctx, run.ID, w.now()); err != nil {
		w.logger.Warn("verify_mark_run_finished_failed", "run_id", run.ID.String(), "error", err)
	}
	_, trErr := w.projects.Transition(ctx, project.TransitionRequest{
		ProjectID: j.ProjectID,
		From:      []project.State{project.StateVerifying},
		To:        project.StateReporting,
		Actor:     project.SystemActor,
	})
	if trErr != nil {
		var invErr *project.ErrInvalidState
		if errors.As(trErr, &invErr) {
			// Project was already moved to a terminal state (e.g. cancelled).
			return context.Canceled
		}
		return fmt.Errorf("verify: transition to reporting: %w", trErr)
	}
	return nil
}

func (w *Job) prepareCandidates(ctx context.Context, projectID uuid.UUID, items []Item) ([]preparedCandidate, error) {
	approvedPlans, err := approval.ApprovedPlans(ctx, w.pool, projectID)
	if err != nil {
		var integrityErr *approval.PlanIntegrityError
		if errors.As(err, &integrityErr) {
			return nil, jobs.Failure{
				Code:    FailurePlanIntegrityMismatch,
				Message: "approved verification plan failed integrity verification",
			}
		}
		return nil, fmt.Errorf("verify: load approved plans: %w", err)
	}

	if len(approvedPlans) != len(items) {
		return nil, jobs.Failure{
			Code:    FailurePlanIntegrityMismatch,
			Message: "approved candidate set no longer matches verification snapshot",
		}
	}
	byID := make(map[string]approval.ApprovedPlan, len(approvedPlans))
	for _, ap := range approvedPlans {
		byID[ap.Candidate.ID] = ap
	}

	var cm *model.CanonicalModel
	if w.staticRepo != nil {
		res, sErr := w.staticRepo.Results(ctx, projectID)
		if sErr != nil && !errors.Is(sErr, static.ErrNotFound) {
			return nil, fmt.Errorf("verify: load canonical model: %w", sErr)
		}
		if res != nil {
			cm = res.Model
		}
	}

	envBuilder := plan.NewEnvBuilder(w.authContexts)
	prepared := make([]preparedCandidate, 0, len(items))
	for _, item := range items {
		ap, ok := byID[item.CandidateID]
		if !ok || ap.PlanHash != item.ApprovedPlanHash {
			return nil, jobs.Failure{
				Code:    FailurePlanIntegrityMismatch,
				Message: fmt.Sprintf("approved plan hash mismatch for candidate %q", item.CandidateID),
			}
		}

		parsedBase, uErr := url.Parse(ap.BaseURL)
		if uErr != nil || parsedBase.Scheme == "" || parsedBase.Host == "" {
			return nil, jobs.Failure{
				Code:    FailurePlanIntegrityMismatch,
				Message: fmt.Sprintf("invalid base URL for candidate %q", item.CandidateID),
			}
		}

		targetEnv, displays, bErr := envBuilder.Build(ctx, w.pool, projectID, parsedBase, cm)
		if bErr != nil {
			return nil, fmt.Errorf("verify: build target env: %w", bErr)
		}

		creds, cErr := buildCredBindingsForRequests(ap.Requests, displays)
		if cErr != nil {
			return nil, jobs.Failure{
				Code:    FailurePlanIntegrityMismatch,
				Message: fmt.Sprintf("auth context mismatch for candidate %q", item.CandidateID),
			}
		}

		recomputed, hErr := plan.Hash(ap.Requests, creds)
		if hErr != nil || recomputed != item.ApprovedPlanHash {
			return nil, jobs.Failure{
				Code:    FailurePlanIntegrityMismatch,
				Message: fmt.Sprintf("recomputed plan hash mismatch for candidate %q", item.CandidateID),
			}
		}

		prepared = append(prepared, preparedCandidate{
			item: item,
			ap:   ap,
			env:  targetEnv,
		})
	}
	return prepared, nil
}

func buildCredBindingsForRequests(reqs []checks.PlannedRequest, displays map[string][]plan.HeaderDisplay) ([]plan.CredBinding, error) {
	seen := make(map[string]struct{})
	var names []string
	for _, r := range reqs {
		if r.AuthCtx == "" || r.AuthCtx == authctx.AnonymousName {
			continue
		}
		if _, ok := seen[r.AuthCtx]; ok {
			continue
		}
		seen[r.AuthCtx] = struct{}{}
		names = append(names, r.AuthCtx)
	}
	slices.Sort(names)

	creds := make([]plan.CredBinding, 0, len(names))
	for _, name := range names {
		hdrs, ok := displays[name]
		if !ok {
			return nil, fmt.Errorf("missing active auth context %q", name)
		}
		creds = append(creds, plan.CredBinding{
			AuthCtx: name,
			Headers: hdrs,
		})
	}
	return creds, nil
}

func (w *Job) verifyCandidate(
	jobCtx context.Context,
	runCtx context.Context,
	runID uuid.UUID,
	projectID uuid.UUID,
	pc preparedCandidate,
	harness checks.Sender,
	abort *AuditAbort,
) (FindingRecord, error) {
	startedAt := w.now()
	cand := pc.ap.Candidate
	srcRef := SourceRef{}
	if cand.SourceRef != nil {
		srcRef = SourceRef{File: cand.SourceRef.File, Line: cand.SourceRef.Line}
	}

	baseRec := FindingRecord{
		ID:                uuid.New(),
		ProjectID:         projectID,
		RunID:             runID,
		CandidateID:       cand.ID,
		Class:             cand.Class,
		EndpointID:        cand.Endpoint.ID,
		SourceRef:         srcRef,
		TentativeSeverity: cand.Tentative,
		Destructive:       pc.ap.Destructive,
		PlanHash:          pc.item.ApprovedPlanHash,
		StartedAt:         startedAt,
	}

	chk, registered := w.registry.Get(cand.Class)
	if !registered {
		reason := ReasonCheckUnavailable
		baseRec.Verdict = checks.VerdictInconclusive
		baseRec.ReasonCode = &reason
		baseRec.Reasoning = fmt.Sprintf("no check is registered for vulnerability class %q", cand.Class)
		baseRec.FinishedAt = w.now()
		return baseRec, nil
	}

	candCtx, candCancel := context.WithTimeout(runCtx, w.candidateTimeout)
	defer candCancel()

	type verifyOutcome struct {
		res checks.VerifyResult
		obs *Observer
		err error
	}
	doneCh := make(chan verifyOutcome, 1)
	go func() {
		res, obs, err := RunCandidateWithChain(
			candCtx,
			chk,
			cand,
			pc.env,
			pc.ap.Requests,
			harness,
			w.recorder,
			w.pool,
			projectID,
			abort,
		)
		doneCh <- verifyOutcome{res: res, obs: obs, err: err}
	}()

	var (
		outcome           verifyOutcome
		hasOutcome        bool
		timedOutAbandoned bool
	)

	select {
	case outcome = <-doneCh:
		hasOutcome = true
	case <-candCtx.Done():
		if abort.Aborted() {
			return FindingRecord{}, jobs.Failure{
				Code:    FailureAuditUnavailable,
				Message: "audit trail recording failed during verification",
			}
		}
		if jobCtx.Err() != nil {
			return FindingRecord{}, jobCtx.Err()
		}
		// Candidate timeout reached; wait up to gracePeriod for Check to unwind.
		timer := time.NewTimer(w.gracePeriod)
		select {
		case outcome = <-doneCh:
			hasOutcome = true
		case <-runCtx.Done():
			timer.Stop()
			if abort.Aborted() {
				return FindingRecord{}, jobs.Failure{
					Code:    FailureAuditUnavailable,
					Message: "audit trail recording failed during verification",
				}
			}
			return FindingRecord{}, jobCtx.Err()
		case <-timer.C:
			timedOutAbandoned = true
			w.logger.Warn("verify_candidate_check_abandoned_after_grace",
				"project_id", projectID.String(),
				"candidate_id", cand.ID,
				"class", string(cand.Class),
			)
		}
		timer.Stop()
	}

	if abort.Aborted() {
		return FindingRecord{}, jobs.Failure{
			Code:    FailureAuditUnavailable,
			Message: "audit trail recording failed during verification",
		}
	}
	if jobCtx.Err() != nil {
		return FindingRecord{}, jobCtx.Err()
	}

	timedOut := timedOutAbandoned || errors.Is(candCtx.Err(), context.DeadlineExceeded)
	if hasOutcome && outcome.err != nil && !timedOut {
		w.logger.Warn("verify_candidate_check_error",
			"project_id", projectID.String(),
			"candidate_id", cand.ID,
			"class", string(cand.Class),
			"error", outcome.err,
		)
	}

	verdict, reasonCode, reasoning := MapVerdict(outcome.res, outcome.err, timedOut)
	baseRec.Verdict = verdict
	baseRec.ReasonCode = reasonCode
	baseRec.Reasoning = reasoning
	if hasOutcome {
		baseRec.Exchanges = BuildExchangeRecords(outcome.res.Evidence.Exchanges, outcome.obs)
	}
	baseRec.FinishedAt = w.now()
	return baseRec, nil
}

// MapVerdict maps the outcome of checks.RunVerify into (verdict, reasonCode, reasoning)
// according to Design D8. Internal error strings are never copied into reasoning.
func MapVerdict(res checks.VerifyResult, verifyErr error, timedOut bool) (checks.Verdict, *string, string) {
	if timedOut {
		if verifyErr != nil || res.Verdict == checks.VerdictInconclusive {
			code := ReasonVerifyTimeout
			return checks.VerdictInconclusive, &code, "verification exceeded the per-candidate timeout"
		}
	}
	if verifyErr != nil {
		code := ReasonVerifyError
		return checks.VerdictInconclusive, &code, "verification failed due to a check execution error"
	}
	if len(res.Violations) > 0 {
		code := ReasonContractViolation
		reasoning := res.Evidence.Reasoning
		if reasoning == "" {
			reasoning = "check attempted a request outside the approved verification plan"
		}
		return checks.VerdictInconclusive, &code, reasoning
	}
	return res.Verdict, nil, res.Evidence.Reasoning
}
