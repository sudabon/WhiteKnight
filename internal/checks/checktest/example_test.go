package checktest_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/checks/checktest"
	"github.com/sudabon/whiteknight/internal/model"
)

type exampleCheck struct{}

func (exampleCheck) Class() model.VulnClass { return model.ClassBOLA }
func (exampleCheck) Destructive() bool      { return false }

func (exampleCheck) Propose(_ context.Context, m *model.CanonicalModel) ([]checks.Candidate, error) {
	if len(m.Endpoints) == 0 {
		return nil, nil
	}
	ep := m.Endpoints[0]
	return []checks.Candidate{{
		Class:     model.ClassBOLA,
		Endpoint:  model.EndpointRef{ID: ep.ID},
		SourceRef: &model.SourceLocation{File: "handler.go", Line: 10},
		Rationale: "endpoint reads order by path parameter without owner check",
		Tentative: model.SeverityHigh,
	}}, nil
}

func (exampleCheck) Plan(_ context.Context, _ checks.Candidate, env *checks.TargetEnv) ([]checks.PlannedRequest, error) {
	target := env.BaseURL.JoinPath("orders", "202").String()
	return []checks.PlannedRequest{
		{AuthCtx: "userB", Method: http.MethodGet, URL: target, Note: "owner baseline"},
		{AuthCtx: "userA", Method: http.MethodGet, URL: target, Note: "cross-user read"},
	}, nil
}

func (e exampleCheck) Verify(ctx context.Context, c checks.Candidate, env *checks.TargetEnv, send checks.Sender) (checks.Verdict, checks.Evidence, error) {
	plan, err := e.Plan(ctx, c, env)
	if err != nil {
		return checks.VerdictInconclusive, checks.Evidence{}, err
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
			return checks.VerdictInconclusive, checks.Evidence{Reasoning: "send error"}, nil
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return checks.VerdictInconclusive, checks.Evidence{Reasoning: "read error"}, nil
		}
		statuses[i] = resp.StatusCode
		bodies[i] = body
	}
	if statuses[0] == http.StatusOK && statuses[1] == http.StatusOK && bytes.Equal(bodies[0], bodies[1]) {
		return checks.VerdictVulnerable, checks.Evidence{Reasoning: "cross-user read matched owner response"}, nil
	}
	if statuses[0] == http.StatusOK && statuses[1] == http.StatusNotFound {
		return checks.VerdictNotVulnerable, checks.Evidence{Reasoning: "cross-user read denied with 404"}, nil
	}
	return checks.VerdictInconclusive, checks.Evidence{Reasoning: "inconclusive response"}, nil
}

type exampleTB struct{ failed bool }

func (t *exampleTB) Helper()                   {}
func (t *exampleTB) Errorf(_ string, _ ...any) { t.failed = true }
func (t *exampleTB) Fatalf(_ string, _ ...any) { t.failed = true }

func ExampleRun() {
	m := &model.CanonicalModel{
		Endpoints: []model.Endpoint{{ID: "ep-1", Method: http.MethodGet, PathTemplate: "/orders/{id}"}},
	}
	tb := &exampleTB{}
	checktest.Run(tb, exampleCheck{}, checktest.Suite{
		Model: m,
		NewEnv: func() *checks.TargetEnv {
			return &checks.TargetEnv{
				BaseURL: &url.URL{Scheme: "https", Host: "api.example.com"},
				Model:   m,
				AuthContexts: []checks.AuthContextInfo{
					{Name: "userA", CredentialHeaders: []string{"Authorization"}},
					{Name: "userB", CredentialHeaders: []string{"Authorization"}},
				},
			}
		},
		Scenarios: []checktest.Scenario{
			{
				Name: "vulnerable",
				Responses: map[int]checktest.ScriptedResponse{
					0: {StatusCode: http.StatusOK, Body: []byte(`{"id":"202"}`)},
					1: {StatusCode: http.StatusOK, Body: []byte(`{"id":"202"}`)},
				},
				ExpectedVerdict: checks.VerdictVulnerable,
			},
			{
				Name: "not_vulnerable",
				Responses: map[int]checktest.ScriptedResponse{
					0: {StatusCode: http.StatusOK, Body: []byte(`{"id":"202"}`)},
					1: {StatusCode: http.StatusNotFound, Body: []byte(`{"error":"not found"}`)},
				},
				ExpectedVerdict: checks.VerdictNotVulnerable,
			},
		},
	})
	fmt.Println("passed:", !tb.failed)
	// Output:
	// passed: true
}
