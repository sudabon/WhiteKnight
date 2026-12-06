package checktest

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
)

// referenceCheck is a minimal contract-compliant BOLA Check used to test checktest itself.
type referenceCheck struct{}

func (referenceCheck) Class() model.VulnClass { return model.ClassBOLA }
func (referenceCheck) Destructive() bool      { return false }

func (referenceCheck) Propose(_ context.Context, m *model.CanonicalModel) ([]checks.Candidate, error) {
	if m == nil {
		return nil, nil
	}
	var out []checks.Candidate
	for _, ep := range m.Endpoints {
		if ep.Method == http.MethodGet && ep.PathTemplate == "/orders/{id}" {
			out = append(out, checks.Candidate{
				Class:         model.ClassBOLA,
				Endpoint:      model.EndpointRef{ID: ep.ID},
				SourceRef:     &model.SourceLocation{File: "internal/orders/handler.go", Line: 42},
				Rationale:     "GET /orders/{id} fetches an order by path id without ownership verification",
				Tentative:     model.SeverityHigh,
				Discriminator: "id",
			})
		}
	}
	return out, nil
}

func (referenceCheck) Plan(_ context.Context, _ checks.Candidate, env *checks.TargetEnv) ([]checks.PlannedRequest, error) {
	if env == nil || env.BaseURL == nil {
		return nil, &checks.NotPlannableError{Reason: "base URL is missing"}
	}
	userA, okA := env.LookupAuthContext("userA")
	userB, okB := env.LookupAuthContext("userB")
	if !okA || !okB || len(userB.KnownObjectIDs["order"]) == 0 {
		return nil, &checks.NotPlannableError{Reason: "requires userA and userB with known order ID"}
	}
	targetID := userB.KnownObjectIDs["order"][0]
	targetURL := env.BaseURL.JoinPath("orders", targetID).String()
	return []checks.PlannedRequest{
		{
			AuthCtx: userB.Name,
			Method:  http.MethodGet,
			URL:     targetURL,
			Headers: map[string]string{"Accept": "application/json"},
			Note:    "Baseline read by owner userB",
		},
		{
			AuthCtx: userA.Name,
			Method:  http.MethodGet,
			URL:     targetURL,
			Headers: map[string]string{"Accept": "application/json"},
			Note:    "Cross-user read by userA",
		},
	}, nil
}

func (r referenceCheck) Verify(ctx context.Context, c checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
	plan, err := r.Plan(ctx, c, env)
	if err != nil {
		return checks.VerdictInconclusive, checks.Evidence{Reasoning: err.Error()}, nil
	}

	bodies := make([][]byte, len(plan))
	statuses := make([]int, len(plan))
	for i, pr := range plan {
		req, reqErr := checks.NewRequest(ctx, pr)
		if reqErr != nil {
			return checks.VerdictInconclusive, checks.Evidence{}, reqErr
		}
		resp, doErr := send.Do(ctx, req)
		if doErr != nil {
			return checks.VerdictInconclusive, checks.Evidence{Reasoning: fmt.Sprintf("request %d failed", i)}, nil
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil || checks.BodyTruncated(resp) {
			return checks.VerdictInconclusive, checks.Evidence{Reasoning: "incomplete or truncated response"}, nil
		}
		statuses[i] = resp.StatusCode
		bodies[i] = body
	}

	if statuses[0] != http.StatusOK {
		return checks.VerdictInconclusive, checks.Evidence{Reasoning: "baseline did not return 200"}, nil
	}
	if statuses[1] == http.StatusOK && bytes.Equal(bodies[0], bodies[1]) {
		return checks.VerdictVulnerable, checks.Evidence{Reasoning: "userA received identical order payload owned by userB"}, nil
	}
	if statuses[1] == http.StatusForbidden || statuses[1] == http.StatusNotFound {
		return checks.VerdictNotVulnerable, checks.Evidence{Reasoning: "cross-user order access denied"}, nil
	}
	return checks.VerdictInconclusive, checks.Evidence{Reasoning: "unexpected cross-user status"}, nil
}

func referenceModel() *model.CanonicalModel {
	return &model.CanonicalModel{
		Endpoints: []model.Endpoint{
			{ID: "ep-orders-get", Method: http.MethodGet, PathTemplate: "/orders/{id}"},
		},
	}
}

func referenceEnvFactory() func() *checks.TargetEnv {
	return func() *checks.TargetEnv {
		return &checks.TargetEnv{
			BaseURL: &url.URL{Scheme: "https", Host: "api.example.com"},
			Model:   referenceModel(),
			AuthContexts: []checks.AuthContextInfo{
				{Name: "userA", CredentialHeaders: []string{"Authorization"}, KnownObjectIDs: map[string][]string{"order": {"101"}}},
				{Name: "userB", CredentialHeaders: []string{"Authorization"}, KnownObjectIDs: map[string][]string{"order": {"202"}}},
			},
		}
	}
}

func TestKitPassesReferenceCheck(t *testing.T) {
	Run(t, referenceCheck{}, Suite{
		Model:  referenceModel(),
		NewEnv: referenceEnvFactory(),
		Scenarios: []Scenario{
			{
				Name: "vulnerable when cross-user receives same body",
				Responses: map[int]ScriptedResponse{
					0: {StatusCode: http.StatusOK, Body: []byte(`{"id":"202","owner":"userB"}`)},
					1: {StatusCode: http.StatusOK, Body: []byte(`{"id":"202","owner":"userB"}`)},
				},
				ExpectedVerdict: checks.VerdictVulnerable,
			},
			{
				Name: "not_vulnerable when cross-user receives 404",
				Responses: map[int]ScriptedResponse{
					0: {StatusCode: http.StatusOK, Body: []byte(`{"id":"202","owner":"userB"}`)},
					1: {StatusCode: http.StatusNotFound, Body: []byte(`{"error":"not found"}`)},
				},
				ExpectedVerdict: checks.VerdictNotVulnerable,
			},
			{
				Name: "inconclusive when baseline fails",
				Responses: map[int]ScriptedResponse{
					0: {StatusCode: http.StatusInternalServerError, Body: []byte(`error`)},
					1: {StatusCode: http.StatusNotFound, Body: []byte(`not found`)},
				},
				ExpectedVerdict: checks.VerdictInconclusive,
			},
		},
	})
}

type fakeTB struct {
	errors []string
}

func (f *fakeTB) Helper() {}

func (f *fakeTB) Errorf(format string, args ...any) {
	f.errors = append(f.errors, fmt.Sprintf(format, args...))
}

func (f *fakeTB) Fatalf(format string, args ...any) {
	f.errors = append(f.errors, fmt.Sprintf(format, args...))
}

func (f *fakeTB) joined() string {
	return strings.Join(f.errors, "\n")
}

// violatingCheck embeds referenceCheck and overrides selected methods for negative testing.
type violatingCheck struct {
	referenceCheck
	classFn       func() model.VulnClass
	destructiveFn func() bool
	proposeFn     func(ctx context.Context, m *model.CanonicalModel) ([]checks.Candidate, error)
	planFn        func(ctx context.Context, c checks.Candidate, env *checks.TargetEnv) ([]checks.PlannedRequest, error)
	verifyFn      func(ctx context.Context, c checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error)
}

func (v *violatingCheck) Class() model.VulnClass {
	if v.classFn != nil {
		return v.classFn()
	}
	return v.referenceCheck.Class()
}

func (v *violatingCheck) Destructive() bool {
	if v.destructiveFn != nil {
		return v.destructiveFn()
	}
	return v.referenceCheck.Destructive()
}

func (v *violatingCheck) Propose(ctx context.Context, m *model.CanonicalModel) ([]checks.Candidate, error) {
	if v.proposeFn != nil {
		return v.proposeFn(ctx, m)
	}
	return v.referenceCheck.Propose(ctx, m)
}

func (v *violatingCheck) Plan(ctx context.Context, c checks.Candidate, env *checks.TargetEnv) ([]checks.PlannedRequest, error) {
	if v.planFn != nil {
		return v.planFn(ctx, c, env)
	}
	return v.referenceCheck.Plan(ctx, c, env)
}

func (v *violatingCheck) Verify(ctx context.Context, c checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
	if v.verifyFn != nil {
		return v.verifyFn(ctx, c, env, send)
	}
	return v.referenceCheck.Verify(ctx, c, env, send)
}

func TestKitDetects(t *testing.T) {
	defaultSuite := func(expected checks.Verdict) Suite {
		return Suite{
			Model:  referenceModel(),
			NewEnv: referenceEnvFactory(),
			Scenarios: []Scenario{
				{
					Name: "default",
					Responses: map[int]ScriptedResponse{
						0: {StatusCode: http.StatusOK, Body: []byte(`{"id":"202"}`)},
						1: {StatusCode: http.StatusOK, Body: []byte(`{"id":"202"}`)},
					},
					ExpectedVerdict: expected,
				},
			},
		}
	}

	t.Run("unplanned send", func(t *testing.T) {
		chk := &violatingCheck{
			verifyFn: func(ctx context.Context, _ checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
				req, err := checks.NewRequest(ctx, checks.PlannedRequest{
					AuthCtx: "userA",
					Method:  http.MethodGet,
					URL:     env.BaseURL.JoinPath("orders", "999").String(),
				})
				if err != nil {
					return checks.VerdictInconclusive, checks.Evidence{}, err
				}
				resp, _ := send.Do(ctx, req)
				if resp != nil {
					_ = resp.Body.Close()
				}
				return checks.VerdictNotVulnerable, checks.Evidence{Reasoning: "sent unplanned"}, nil
			},
		}
		tb := &fakeTB{}
		Run(tb, chk, defaultSuite(checks.VerdictNotVulnerable))
		if len(tb.errors) == 0 || !strings.Contains(tb.joined(), "計画外送信") {
			t.Fatalf("fakeTB errors = %q, want mention of 計画外送信", tb.joined())
		}
	})

	t.Run("time-dependent non-deterministic plan", func(t *testing.T) {
		var seq atomic.Int64
		chk := &violatingCheck{
			planFn: func(ctx context.Context, c checks.Candidate, env *checks.TargetEnv) ([]checks.PlannedRequest, error) {
				base, err := referenceCheck{}.Plan(ctx, c, env)
				if err != nil {
					return nil, err
				}
				// Simulate wall-clock timestamp embedded in plan URL/header.
				nonce := time.Now().UnixNano() + seq.Add(1)
				base[0].Headers["X-Trace-Time"] = fmt.Sprintf("%d", nonce)
				return base, nil
			},
		}
		tb := &fakeTB{}
		Run(tb, chk, defaultSuite(checks.VerdictVulnerable))
		if len(tb.errors) == 0 || !strings.Contains(tb.joined(), "正規形の不一致") {
			t.Fatalf("fakeTB errors = %q, want mention of 正規形の不一致", tb.joined())
		}
	})

	t.Run("vulnerable without sending any request", func(t *testing.T) {
		chk := &violatingCheck{
			verifyFn: func(_ context.Context, _ checks.Candidate, _ *checks.TargetEnv, _ checks.Sender) (checks.Verdict, checks.Evidence, error) {
				return checks.VerdictVulnerable, checks.Evidence{Reasoning: "guessed without HTTP exchange"}, nil
			},
		}
		tb := &fakeTB{}
		Run(tb, chk, defaultSuite(checks.VerdictInconclusive))
		if len(tb.errors) == 0 || !strings.Contains(tb.joined(), "証拠規則違反") {
			t.Fatalf("fakeTB errors = %q, want mention of 証拠規則違反", tb.joined())
		}
	})

	t.Run("missing SourceRef in Propose", func(t *testing.T) {
		chk := &violatingCheck{
			proposeFn: func(ctx context.Context, m *model.CanonicalModel) ([]checks.Candidate, error) {
				cands, err := referenceCheck{}.Propose(ctx, m)
				if err != nil {
					return nil, err
				}
				cands[0].SourceRef = nil
				return cands, nil
			},
		}
		tb := &fakeTB{}
		Run(tb, chk, defaultSuite(checks.VerdictVulnerable))
		if len(tb.errors) == 0 || !strings.Contains(tb.joined(), "SourceRef") {
			t.Fatalf("fakeTB errors = %q, want mention of SourceRef", tb.joined())
		}
	})

	t.Run("fluctuating Destructive", func(t *testing.T) {
		var toggle atomic.Bool
		chk := &violatingCheck{
			destructiveFn: func() bool {
				return toggle.Swap(!toggle.Load())
			},
		}
		tb := &fakeTB{}
		Run(tb, chk, defaultSuite(checks.VerdictVulnerable))
		if len(tb.errors) == 0 || !strings.Contains(tb.joined(), "Destructive の不一致") {
			t.Fatalf("fakeTB errors = %q, want mention of Destructive の不一致", tb.joined())
		}
	})

	t.Run("expected verdict mismatch", func(t *testing.T) {
		chk := &violatingCheck{
			verifyFn: func(ctx context.Context, c checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
				_, ev, err := referenceCheck{}.Verify(ctx, c, env, send)
				return checks.VerdictNotVulnerable, ev, err
			},
		}
		tb := &fakeTB{}
		Run(tb, chk, defaultSuite(checks.VerdictVulnerable))
		if len(tb.errors) == 0 || !strings.Contains(tb.joined(), "期待判定の不一致") {
			t.Fatalf("fakeTB errors = %q, want mention of 期待判定の不一致", tb.joined())
		}
	})

	t.Run("vulnerable when all sends error", func(t *testing.T) {
		chk := &violatingCheck{
			verifyFn: func(ctx context.Context, c checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
				plan, err := referenceCheck{}.Plan(ctx, c, env)
				if err != nil {
					return checks.VerdictInconclusive, checks.Evidence{}, err
				}
				for _, pr := range plan {
					req, reqErr := checks.NewRequest(ctx, pr)
					if reqErr != nil {
						return checks.VerdictInconclusive, checks.Evidence{}, reqErr
					}
					resp, doErr := send.Do(ctx, req)
					if resp != nil {
						_ = resp.Body.Close()
					}
					if doErr != nil {
						// Bug: ignores send error and claims vulnerable.
						return checks.VerdictVulnerable, checks.Evidence{Reasoning: "claimed vulnerable on error"}, nil
					}
				}
				return checks.VerdictVulnerable, checks.Evidence{Reasoning: "confirmed"}, nil
			},
		}
		tb := &fakeTB{}
		Run(tb, chk, defaultSuite(checks.VerdictVulnerable))
		if len(tb.errors) == 0 || !strings.Contains(tb.joined(), "全送信エラー") || !strings.Contains(tb.joined(), "証拠規則違反") {
			t.Fatalf("fakeTB errors = %q, want mention of 全送信エラー and 証拠規則違反", tb.joined())
		}
	})
}
