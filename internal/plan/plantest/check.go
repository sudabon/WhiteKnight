// Package plantest provides configurable test Check plugins (x_safe and
// x_destructive) for testing verification planning, approval, and replanning.
// These Checks are never registered in the production registry.
package plantest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
)

const (
	// ClassSafe is the non-destructive test Check class.
	ClassSafe model.VulnClass = "x_safe"
	// ClassDestructive is the destructive test Check class.
	ClassDestructive model.VulnClass = "x_destructive"
)

var pathParamPattern = regexp.MustCompile(`\{[^}]+\}`)

// Mode controls the behavior of Check.Plan.
type Mode int

const (
	// ModeNormal returns deterministic valid PlannedRequests (or CustomRequests if set).
	ModeNormal Mode = iota
	// ModeNotPlannable returns *checks.NotPlannableError with NotPlannableReason.
	ModeNotPlannable
	// ModePanic panics with PanicMessage inside Plan.
	ModePanic
	// ModeBlock blocks until BlockRelease is closed (ignoring ctx to test timeouts).
	ModeBlock
	// ModeError returns PlanErr.
	ModeError
)

// Config configures a test Check.
type Config struct {
	Mode               Mode
	NotPlannableReason string
	PanicMessage       string
	BlockRelease       <-chan struct{}
	PlanErr            error
	CustomRequests     []checks.PlannedRequest
	AuthCtx            string // overrides default auth context selection when non-empty
	ProposeFn          func(ctx context.Context, m *model.CanonicalModel) ([]checks.Candidate, error)
	PlanFn             func(ctx context.Context, c checks.Candidate, env *checks.TargetEnv) ([]checks.PlannedRequest, error)
	VerifyFn           func(ctx context.Context, c checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error)
}

// Check is a configurable checks.Check implementation for tests.
type Check struct {
	class       model.VulnClass
	destructive bool

	mu           sync.Mutex
	cfg          Config
	recordedEnvs []*checks.TargetEnv
}

// Ensure *Check implements checks.Check.
var _ checks.Check = (*Check)(nil)

// NewSafe creates a non-destructive test Check with class x_safe.
func NewSafe(cfg ...Config) *Check {
	var c Config
	if len(cfg) > 0 {
		c = cfg[0]
	}
	return &Check{
		class:       ClassSafe,
		destructive: false,
		cfg:         c,
	}
}

// NewDestructive creates a destructive test Check with class x_destructive.
func NewDestructive(cfg ...Config) *Check {
	var c Config
	if len(cfg) > 0 {
		c = cfg[0]
	}
	return &Check{
		class:       ClassDestructive,
		destructive: true,
		cfg:         c,
	}
}

// NewCustom creates a test Check with an arbitrary class and destructiveness.
func NewCustom(class model.VulnClass, destructive bool, cfg ...Config) *Check {
	var c Config
	if len(cfg) > 0 {
		c = cfg[0]
	}
	return &Check{
		class:       class,
		destructive: destructive,
		cfg:         c,
	}
}

// SetConfig updates the Check's dynamic configuration safely.
func (c *Check) SetConfig(cfg Config) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cfg = cfg
}

// RecordedEnvs returns copies of every TargetEnv passed to Plan.
func (c *Check) RecordedEnvs() []*checks.TargetEnv {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*checks.TargetEnv, len(c.recordedEnvs))
	for i, env := range c.recordedEnvs {
		out[i] = cloneTargetEnv(env)
	}
	return out
}

// ResetRecordedEnvs clears the recorded TargetEnv history.
func (c *Check) ResetRecordedEnvs() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.recordedEnvs = nil
}

// Class implements checks.Check.
func (c *Check) Class() model.VulnClass { return c.class }

// Destructive implements checks.Check.
func (c *Check) Destructive() bool { return c.destructive }

// Propose implements checks.Check.
func (c *Check) Propose(ctx context.Context, m *model.CanonicalModel) ([]checks.Candidate, error) {
	c.mu.Lock()
	fn := c.cfg.ProposeFn
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx, m)
	}
	if m == nil || len(m.Endpoints) == 0 {
		return nil, nil
	}
	out := make([]checks.Candidate, 0, len(m.Endpoints))
	for i, ep := range m.Endpoints {
		src := &model.SourceLocation{File: "src/app.go", Line: 10 + i}
		if ep.Handler != nil && ep.Handler.Validate() == nil {
			h := *ep.Handler
			src = &h
		}
		sev := model.SeverityMedium
		if c.destructive {
			sev = model.SeverityHigh
		}
		out = append(out, checks.Candidate{
			Class:     c.class,
			Endpoint:  model.EndpointRef{ID: ep.ID},
			SourceRef: src,
			Rationale: fmt.Sprintf("test candidate for %s (%s)", ep.ID, c.class),
			Tentative: sev,
		})
	}
	return out, nil
}

// Plan implements checks.Check.
func (c *Check) Plan(ctx context.Context, cand checks.Candidate, env *checks.TargetEnv) ([]checks.PlannedRequest, error) {
	c.mu.Lock()
	c.recordedEnvs = append(c.recordedEnvs, cloneTargetEnv(env))
	cfg := c.cfg
	c.mu.Unlock()

	if cfg.PlanFn != nil {
		return cfg.PlanFn(ctx, cand, env)
	}

	switch cfg.Mode {
	case ModeNotPlannable:
		reason := cfg.NotPlannableReason
		if reason == "" {
			reason = "not plannable in test"
		}
		return nil, &checks.NotPlannableError{Reason: reason}
	case ModePanic:
		msg := cfg.PanicMessage
		if msg == "" {
			msg = "plantest deliberate panic"
		}
		panic(msg)
	case ModeBlock:
		if cfg.BlockRelease != nil {
			<-cfg.BlockRelease
		} else {
			select {}
		}
		return nil, errors.New("unblocked")
	case ModeError:
		if cfg.PlanErr != nil {
			return nil, cfg.PlanErr
		}
		return nil, errors.New("plantest deliberate error")
	}

	if len(cfg.CustomRequests) > 0 {
		out := make([]checks.PlannedRequest, len(cfg.CustomRequests))
		for i, r := range cfg.CustomRequests {
			r.Headers = maps.Clone(r.Headers)
			r.Body = slices.Clone(r.Body)
			out[i] = r
		}
		return out, nil
	}

	return c.defaultPlan(cand, env, cfg.AuthCtx)
}

func (c *Check) defaultPlan(cand checks.Candidate, env *checks.TargetEnv, forcedAuth string) ([]checks.PlannedRequest, error) {
	if env == nil || env.BaseURL == nil {
		return nil, &checks.NotPlannableError{Reason: "base URL is missing"}
	}

	authCtx := forcedAuth
	if authCtx == "" {
		if len(env.AuthContexts) > 0 {
			authCtx = env.AuthContexts[0].Name
		} else {
			authCtx = "anonymous"
		}
	}

	method := http.MethodGet
	if c.destructive {
		method = http.MethodDelete
	}

	epPath := "/test"
	if env.Model != nil {
		if ep, ok := env.Model.EndpointByID(cand.Endpoint.ID); ok {
			epPath = resolvePathTemplate(ep.PathTemplate)
			if !c.destructive && ep.Method != "" {
				method = ep.Method
			}
		}
	}

	targetURL := joinBaseAndPath(env.BaseURL, epPath)

	return []checks.PlannedRequest{
		{
			AuthCtx: authCtx,
			Method:  method,
			URL:     targetURL,
			Headers: map[string]string{"Accept": "application/json"},
			Body:    nil,
			Note:    fmt.Sprintf("test %s request for %s", c.class, cand.Endpoint.ID),
		},
	}, nil
}

// Verify implements checks.Check.
func (c *Check) Verify(ctx context.Context, cand checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
	c.mu.Lock()
	fn := c.cfg.VerifyFn
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx, cand, env, send)
	}

	planned, err := c.Plan(ctx, cand, env)
	if err != nil {
		return checks.VerdictInconclusive, checks.Evidence{Reasoning: "could not reproduce plan"}, nil
	}

	var gotResponse bool
	var got200 bool
	for _, pr := range planned {
		req, reqErr := checks.NewRequest(ctx, pr)
		if reqErr != nil {
			return checks.VerdictInconclusive, checks.Evidence{Reasoning: reqErr.Error()}, nil
		}
		resp, doErr := send.Do(ctx, req)
		if doErr != nil {
			continue
		}
		gotResponse = true
		if resp.StatusCode == http.StatusOK {
			got200 = true
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}

	if !gotResponse {
		return checks.VerdictInconclusive, checks.Evidence{Reasoning: "all requests failed"}, nil
	}
	if got200 {
		return checks.VerdictVulnerable, checks.Evidence{Reasoning: "target returned HTTP 200 for test probe"}, nil
	}
	return checks.VerdictNotVulnerable, checks.Evidence{Reasoning: "target denied test probe"}, nil
}

func resolvePathTemplate(tmpl string) string {
	if tmpl == "" {
		return "/"
	}
	resolved := pathParamPattern.ReplaceAllString(tmpl, "1")
	if !strings.HasPrefix(resolved, "/") {
		resolved = "/" + resolved
	}
	return resolved
}

func joinBaseAndPath(base *url.URL, epPath string) string {
	u := *base
	basePath := strings.TrimSuffix(u.Path, "/")
	if !strings.HasPrefix(epPath, "/") {
		epPath = "/" + epPath
	}
	u.Path = basePath + epPath
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func cloneTargetEnv(env *checks.TargetEnv) *checks.TargetEnv {
	if env == nil {
		return nil
	}
	cp := &checks.TargetEnv{
		Model: env.Model,
	}
	if env.BaseURL != nil {
		u := *env.BaseURL
		cp.BaseURL = &u
	}
	if env.AuthContexts != nil {
		cp.AuthContexts = make([]checks.AuthContextInfo, len(env.AuthContexts))
		for i, ac := range env.AuthContexts {
			var known map[string][]string
			if ac.KnownObjectIDs != nil {
				known = make(map[string][]string, len(ac.KnownObjectIDs))
				for k, v := range ac.KnownObjectIDs {
					known[k] = slices.Clone(v)
				}
			}
			cp.AuthContexts[i] = checks.AuthContextInfo{
				Name:              ac.Name,
				CredentialHeaders: slices.Clone(ac.CredentialHeaders),
				KnownObjectIDs:    known,
			}
		}
	}
	return cp
}
