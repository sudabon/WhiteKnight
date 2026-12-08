package plan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/model"
)

// Unapprovable reason codes persisted in candidate_plans (except ReasonNotPlanned,
// which is derived at read time when no candidate_plans row exists).
const (
	ReasonOutOfScope       = "out_of_scope"
	ReasonNotPlannable     = "not_plannable"
	ReasonPlanRejected     = "plan_rejected"
	ReasonCheckUnavailable = "check_unavailable"
	ReasonNotPlanned       = "not_planned"
)

var absPathPattern = regexp.MustCompile(`/(?:Users|home|var|tmp|opt|etc|srv|private)/[^\s:,"']+`)

// PlanResult is the persisted or freshly computed planning outcome for a single candidate.
type PlanResult struct {
	ProjectID           uuid.UUID
	CandidateID         string
	Approvable          bool
	Destructive         bool
	BaseURL             string
	Requests            []checks.PlannedRequest
	Credentials         []CredBinding
	PlanHash            string
	UnapprovableCode    string
	UnapprovableMessage string
	PlannedAt           time.Time
}

// Planner executes single-candidate planning shared by initial planning and replanning.
type Planner struct {
	registry      *checks.Registry
	registrations map[model.VulnClass]checks.Registration
	resolver      *BaseURLResolver
	scope         ScopeChecker
	planTimeout   time.Duration
	limits        checks.Limits
	now           func() time.Time
	logger        *slog.Logger
}

// PlannerOption customizes a Planner.
type PlannerOption func(*Planner)

// WithPlanTimeout overrides the per-candidate plan timeout.
func WithPlanTimeout(d time.Duration) PlannerOption {
	return func(p *Planner) {
		if d > 0 {
			p.planTimeout = d
		}
	}
}

// WithPlanLimits overrides the plan validation limits passed to checks.RunPlan.
func WithPlanLimits(limits checks.Limits) PlannerOption {
	return func(p *Planner) {
		p.limits = limits
	}
}

// WithPlannerClock overrides the clock used for PlannedAt timestamps.
func WithPlannerClock(fn func() time.Time) PlannerOption {
	return func(p *Planner) {
		if fn != nil {
			p.now = fn
		}
	}
}

// WithPlannerLogger sets the logger for Planner diagnostics.
func WithPlannerLogger(logger *slog.Logger) PlannerOption {
	return func(p *Planner) {
		if logger != nil {
			p.logger = logger
		}
	}
}

// NewPlanner constructs a Planner from registry and scope.
func NewPlanner(registry *checks.Registry, scope ScopeChecker, opts ...PlannerOption) *Planner {
	regs := make(map[model.VulnClass]checks.Registration)
	if registry != nil {
		for _, r := range registry.List() {
			regs[r.Class] = r
		}
	}
	p := &Planner{
		registry:      registry,
		registrations: regs,
		resolver:      NewBaseURLResolver(scope),
		scope:         scope,
		planTimeout:   config.DefaultPlanTimeout,
		now:           func() time.Time { return time.Now().UTC() },
		logger:        slog.New(slog.DiscardHandler),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	return p
}

// PlanOne generates and validates the verification plan for a single candidate.
// Per-candidate planning failures are returned as an unapprovable PlanResult with nil error.
// Context cancellation or infrastructure errors (such as ScopeChecker errors) return an error.
func (p *Planner) PlanOne(
	ctx context.Context,
	projectID uuid.UUID,
	startURL string,
	cand checks.Candidate,
	m *model.CanonicalModel,
	authInfos []authctx.PlanningInfo,
) (PlanResult, error) {
	if err := ctx.Err(); err != nil {
		return PlanResult{}, err
	}

	now := p.now().UTC().Truncate(time.Microsecond)
	unapprovable := func(destructive bool, code, msg string) PlanResult {
		return PlanResult{
			ProjectID:           projectID,
			CandidateID:         cand.ID,
			Approvable:          false,
			Destructive:         destructive,
			UnapprovableCode:    code,
			UnapprovableMessage: msg,
			PlannedAt:           now,
		}
	}

	// 1. Look up Check registration in the immutable startup registry.
	reg, ok := p.registrations[cand.Class]
	if !ok {
		return unapprovable(false, ReasonCheckUnavailable, fmt.Sprintf("check class %q is not registered", cand.Class)), nil
	}

	// 2. Resolve base URL for the candidate's endpoint.
	var servers []model.Server
	if m != nil {
		if ep, found := m.EndpointByID(cand.Endpoint.ID); found {
			servers = ep.Servers
		}
	}
	baseURL, err := p.resolver.Resolve(ctx, projectID, servers, startURL)
	if err != nil {
		var oos *OutOfScopeError
		if errors.As(err, &oos) {
			return unapprovable(reg.Destructive, ReasonOutOfScope, oos.Error()), nil
		}
		return PlanResult{}, err
	}

	// 3. Build secret-free TargetEnv and execute checks.RunPlan in a goroutine bounded by planTimeout.
	env := BuildEnvFromPlanningInfo(baseURL, m, authInfos)
	displays := BuildDisplaysFromPlanningInfo(authInfos)

	planCtx, cancel := context.WithTimeout(ctx, p.planTimeout)
	defer cancel()

	type runOutcome struct {
		reqs []checks.PlannedRequest
		err  error
	}
	done := make(chan runOutcome, 1)
	go func() {
		reqs, runErr := checks.RunPlan(planCtx, reg.Check, cand, env, checks.WithLimits(p.limits))
		done <- runOutcome{reqs: reqs, err: runErr}
	}()

	var reqs []checks.PlannedRequest
	select {
	case out := <-done:
		if out.err != nil {
			if ctx.Err() != nil {
				return PlanResult{}, ctx.Err()
			}
			var notPlannable *checks.NotPlannableError
			if errors.As(out.err, &notPlannable) {
				return unapprovable(reg.Destructive, ReasonNotPlannable, notPlannable.Reason), nil
			}
			return unapprovable(reg.Destructive, ReasonPlanRejected, sanitizePlanError(out.err.Error())), nil
		}
		reqs = out.reqs
	case <-planCtx.Done():
		if ctx.Err() != nil {
			return PlanResult{}, ctx.Err()
		}
		p.logger.Warn("plan_timeout_abandoned_goroutine",
			"project_id", projectID.String(),
			"candidate_id", cand.ID,
			"class", string(cand.Class),
			"timeout", p.planTimeout.String(),
		)
		return unapprovable(reg.Destructive, ReasonPlanRejected, fmt.Sprintf("plan timed out after %s", p.planTimeout)), nil
	}

	// 4. Defense-in-depth scope precheck on every planned request URL.
	for _, req := range reqs {
		allowed, reason, preErr := p.scope.Precheck(ctx, projectID, req.URL)
		if preErr != nil {
			return PlanResult{}, fmt.Errorf("plan: precheck planned url: %w", preErr)
		}
		if !allowed {
			msg := "planned request URL is out of scope"
			if reason != "" {
				msg = fmt.Sprintf("planned request URL is out of scope (%s)", reason)
			}
			return unapprovable(reg.Destructive, ReasonOutOfScope, msg), nil
		}
	}

	// 5. Gather credential bindings for used non-anonymous contexts and compute plan hash.
	usedSet := make(map[string]struct{})
	for _, req := range reqs {
		if req.AuthCtx != "" && req.AuthCtx != authctx.AnonymousName {
			usedSet[req.AuthCtx] = struct{}{}
		}
	}
	usedCreds := make([]CredBinding, 0, len(usedSet))
	for name := range usedSet {
		hdrs, exists := displays[name]
		if !exists {
			return unapprovable(reg.Destructive, ReasonPlanRejected, fmt.Sprintf("unknown auth context %q", name)), nil
		}
		usedCreds = append(usedCreds, CredBinding{
			AuthCtx: name,
			Headers: slices.Clone(hdrs),
		})
	}
	slices.SortFunc(usedCreds, func(a, b CredBinding) int {
		return cmp.Compare(a.AuthCtx, b.AuthCtx)
	})

	planHash, err := Hash(reqs, usedCreds)
	if err != nil {
		return unapprovable(reg.Destructive, ReasonPlanRejected, sanitizePlanError(err.Error())), nil
	}

	return PlanResult{
		ProjectID:   projectID,
		CandidateID: cand.ID,
		Approvable:  true,
		Destructive: reg.Destructive,
		BaseURL:     baseURL.String(),
		Requests:    reqs,
		Credentials: usedCreds,
		PlanHash:    planHash,
		PlannedAt:   now,
	}, nil
}

func sanitizePlanError(msg string) string {
	return absPathPattern.ReplaceAllString(msg, "<path>")
}
