package investigation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/intake"
	"github.com/sudabon/whiteknight/internal/jobs"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/project"
	"github.com/sudabon/whiteknight/internal/static"
)

// JobKindInvestigate is the job kind registered with jobs.Runner for investigation jobs.
const JobKindInvestigate = "investigate"

// PostStepInput is the read-only input passed to each registered PostStep.
// It intentionally exposes no HTTP sender so investigation remains passive.
type PostStepInput struct {
	ProjectID  uuid.UUID
	Model      *model.CanonicalModel
	Candidates []checks.Candidate
}

// PostStep is an extension point invoked in registration order after candidates
// are persisted and before transitioning to awaiting_approval (e.g. #10 plan generation).
type PostStep interface {
	Name() string
	Run(ctx context.Context, in PostStepInput) error
}

// Normalizer converts raw OpenAPI bytes into a CanonicalModel.
type Normalizer interface {
	Normalize(ctx context.Context, projectID string, doc []byte) (*model.CanonicalModel, error)
}

// StaticAnalyzer runs isolated static analysis against a project source tree.
type StaticAnalyzer interface {
	Analyze(ctx context.Context, projectID uuid.UUID, srcRoot string, baseModel *model.CanonicalModel) (*static.Results, error)
}

// StaticStore persists enriched models, routes, runs, and warnings.
type StaticStore interface {
	SaveResults(ctx context.Context, projectID uuid.UUID, res *static.Results) (bool, error)
}

// CandidateStore persists validated candidates and candidate_rejected warnings.
type CandidateStore interface {
	SaveCandidates(ctx context.Context, projectID uuid.UUID, cands []checks.Candidate, rejected []static.Warning) (bool, error)
}

// StateTransitioner transitions a project between lifecycle states using CAS.
type StateTransitioner interface {
	Transition(ctx context.Context, req project.TransitionRequest) (project.Transition, error)
}

// Deps holds the dependencies of the investigation Pipeline.
// Notice there is intentionally no transport.Sender field anywhere in Deps.
type Deps struct {
	Projects       StateTransitioner
	Sources        intake.Sources
	Normalizer     Normalizer
	Analyzer       StaticAnalyzer
	StaticRepo     StaticStore
	CandidateRepo  CandidateStore
	Registry       *checks.Registry
	ProposeTimeout time.Duration
	Logger         *slog.Logger
}

// Pipeline executes the passive investigation workflow in strict stage order.
type Pipeline struct {
	deps       Deps
	postSteps  []PostStep
	stepNames  map[string]bool
	workDirRef string
}

// NewPipeline constructs a Pipeline from deps.
func NewPipeline(deps Deps) *Pipeline {
	if deps.ProposeTimeout <= 0 {
		deps.ProposeTimeout = config.DefaultProposeTimeout
	}
	if deps.Logger == nil {
		deps.Logger = slog.New(slog.DiscardHandler)
	}
	return &Pipeline{
		deps:      deps,
		stepNames: make(map[string]bool),
	}
}

// RegisterPostStep registers a PostStep at startup. Duplicate or empty names
// return an error so startup fails closed.
func (p *Pipeline) RegisterPostStep(s PostStep) error {
	if s == nil {
		return errors.New("investigation: cannot register nil PostStep")
	}
	name := s.Name()
	if name == "" {
		return errors.New("investigation: PostStep name must not be empty")
	}
	if p.stepNames[name] {
		return fmt.Errorf("investigation: duplicate PostStep name %q", name)
	}
	p.stepNames[name] = true
	p.postSteps = append(p.postSteps, s)
	return nil
}

// HandleJob adapts Pipeline.Run to jobs.Handler, translating typed pipeline
// errors into jobs.Failure so jobs.Runner records the exact code and sanitized message.
func (p *Pipeline) HandleJob(ctx context.Context, j jobs.Job) error {
	err := p.Run(ctx, j.ProjectID)
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var invErr *Error
	if errors.As(err, &invErr) && invErr != nil {
		return jobs.Failure{
			Code:    invErr.Code,
			Message: invErr.Message,
		}
	}
	return jobs.Failure{
		Code:    CodeInternalError,
		Message: SanitizeMessage(err.Error(), "", p.workDirRef),
	}
}

// Run executes the investigation stages in order:
//  1. Normalize OpenAPI
//  2. Static analysis (route matching, handler resolution, DataFlow attribution)
//  3. Persist enriched CanonicalModel and static results (before Propose)
//  4. Run Propose on all registered Checks (with recover & per-check timeout)
//  5. Validate, deduplicate, and persist candidates + candidate_rejected warnings
//  6. Run registered PostSteps in registration order
//  7. Transition investigating -> awaiting_approval (no-op on CAS mismatch / cancel)
func (p *Pipeline) Run(ctx context.Context, projectID uuid.UUID) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	// Load source directory and OpenAPI bytes from intake (#2).
	src, err := p.deps.Sources.Get(ctx, projectID.String())
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return MapFailure(StageInternal, fmt.Errorf("load project sources: %w", err), "", p.workDirRef)
	}
	rc, err := p.deps.Sources.OpenOpenAPI(ctx, projectID.String())
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return MapFailure(StageInternal, fmt.Errorf("open project OpenAPI document: %w", err), src.Dir, p.workDirRef)
	}
	openAPIBytes, readErr := io.ReadAll(rc)
	_ = rc.Close()
	if readErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return MapFailure(StageInternal, fmt.Errorf("read project OpenAPI document: %w", readErr), src.Dir, p.workDirRef)
	}

	// Stage 1: Normalize (#6).
	if cErr := ctx.Err(); cErr != nil {
		return cErr
	}
	baseModel, err := p.deps.Normalizer.Normalize(ctx, projectID.String(), openAPIBytes)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return MapFailure(StageNormalize, err, src.Dir, p.workDirRef)
	}

	// Stage 2: Static hotspot analysis.
	if cErr := ctx.Err(); cErr != nil {
		return cErr
	}
	staticRes, err := p.deps.Analyzer.Analyze(ctx, projectID, src.Dir, baseModel)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return MapFailure(StageStatic, err, src.Dir, p.workDirRef)
	}

	// Stage 3: Persist enriched CanonicalModel and static results BEFORE Propose.
	if cErr := ctx.Err(); cErr != nil {
		return cErr
	}
	saved, err := p.deps.StaticRepo.SaveResults(ctx, projectID, staticRes)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return MapFailure(StageInternal, fmt.Errorf("save static analysis results: %w", err), src.Dir, p.workDirRef)
	}
	if !saved {
		// Project is no longer investigating (e.g. cancelled); stop cleanly.
		return nil
	}

	// Stage 4: Run Propose on every registered Check in registry order.
	var batches []ProposedBatch
	if p.deps.Registry != nil {
		for _, reg := range p.deps.Registry.List() {
			if cErr := ctx.Err(); cErr != nil {
				return cErr
			}
			modelCopy, copyErr := deepCopyModel(staticRes.Model)
			if copyErr != nil {
				return MapFailure(StageInternal, fmt.Errorf("copy model for check %s: %w", reg.Class, copyErr), src.Dir, p.workDirRef)
			}
			cands, propErr := p.runCheckPropose(ctx, reg, modelCopy)
			if propErr != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return MapFailure(StagePropose, propErr, src.Dir, p.workDirRef)
			}
			batches = append(batches, ProposedBatch{
				CheckClass: reg.Class,
				Candidates: cands,
			})
		}
	}

	// Stage 5: Validate, merge, and persist candidates + candidate_rejected warnings.
	if cErr := ctx.Err(); cErr != nil {
		return cErr
	}
	merged, rejected := ValidateAndMergeCandidates(src.Dir, staticRes.Model, batches)
	saved, err = p.deps.CandidateRepo.SaveCandidates(ctx, projectID, merged, rejected)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return MapFailure(StageInternal, fmt.Errorf("save candidates: %w", err), src.Dir, p.workDirRef)
	}
	if !saved {
		return nil
	}

	// Stage 6: Run registered PostSteps in registration order.
	for _, step := range p.postSteps {
		if err := ctx.Err(); err != nil {
			return err
		}
		modelCopy, copyErr := deepCopyModel(staticRes.Model)
		if copyErr != nil {
			return MapFailure(StageInternal, fmt.Errorf("copy model for post step %s: %w", step.Name(), copyErr), src.Dir, p.workDirRef)
		}
		in := PostStepInput{
			ProjectID:  projectID,
			Model:      modelCopy,
			Candidates: append([]checks.Candidate(nil), merged...),
		}
		if err := step.Run(ctx, in); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return MapFailure(StagePostStep, fmt.Errorf("post step %q failed: %w", step.Name(), err), src.Dir, p.workDirRef)
		}
	}

	// Stage 7: CAS transition investigating -> awaiting_approval.
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := p.deps.Projects.Transition(ctx, project.TransitionRequest{
		ProjectID: projectID,
		From:      []project.State{project.StateInvestigating},
		To:        project.StateAwaitingApproval,
		Actor:     project.SystemActor,
	}); err != nil {
		var invErr *project.ErrInvalidState
		if errors.As(err, &invErr) {
			// Concurrent cancel transitioned the project away from investigating; leave it untouched.
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return MapFailure(StageInternal, fmt.Errorf("transition to awaiting_approval: %w", err), src.Dir, p.workDirRef)
	}

	return nil
}

func (p *Pipeline) runCheckPropose(ctx context.Context, reg checks.Registration, m *model.CanonicalModel) (cands []checks.Candidate, err error) {
	pCtx, cancel := context.WithTimeout(ctx, p.deps.ProposeTimeout)
	defer cancel()

	defer func() {
		if rec := recover(); rec != nil {
			cands = nil
			err = fmt.Errorf("check %q panicked during Propose", reg.Class)
		}
	}()

	cands, err = reg.Check.Propose(pCtx, m)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("check %q Propose failed: %w", reg.Class, err)
	}
	return cands, nil
}

func deepCopyModel(m *model.CanonicalModel) (*model.CanonicalModel, error) {
	if m == nil {
		return nil, nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	var out model.CanonicalModel
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
