package bola_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/checks/bola"
	"github.com/sudabon/whiteknight/internal/checks/checktest"
	"github.com/sudabon/whiteknight/internal/model"
)

// owners maps the order IDs used in these tests to their owners.
var owners = map[string]string{"1001": "userA", "2001": "userB", "3001": "admin"}

func orderBody(id string) []byte {
	return fmt.Appendf(nil, `{"id":%s,"owner":%q,"item":"book"}`, id, owners[id])
}

// respond describes how the target answers principal's request for an order.
type respond func(principal, id string) checktest.ScriptedResponse

// script builds the FakeSender script for a plan from a response function.
func script(t *testing.T, plan []checks.PlannedRequest, fn respond) map[int]checktest.ScriptedResponse {
	t.Helper()
	out := make(map[int]checktest.ScriptedResponse, len(plan))
	for i, pr := range plan {
		out[i] = fn(pr.AuthCtx, path.Base(pr.URL))
	}
	return out
}

// vulnerableTarget returns every order to every authenticated principal.
func vulnerableTarget(principal, id string) checktest.ScriptedResponse {
	if principal == "anonymous" {
		return checktest.ScriptedResponse{StatusCode: http.StatusUnauthorized, Body: []byte(`{"error":"unauthorized"}`)}
	}
	return checktest.ScriptedResponse{StatusCode: http.StatusOK, Body: orderBody(id)}
}

// fixedTarget returns orders to their owners only.
func fixedTarget(principal, id string) checktest.ScriptedResponse {
	switch {
	case principal == "anonymous":
		return checktest.ScriptedResponse{StatusCode: http.StatusUnauthorized, Body: []byte(`{"error":"unauthorized"}`)}
	case owners[id] == principal:
		return checktest.ScriptedResponse{StatusCode: http.StatusOK, Body: orderBody(id)}
	default:
		return checktest.ScriptedResponse{StatusCode: http.StatusNotFound, Body: []byte(`{"error":"not_found"}`)}
	}
}

func threeUserEnv() *checks.TargetEnv {
	return newEnv("http://wk-target-go-echo-vulnerable:8080", ordersModel(), threeUsers)
}

func runVerify(t *testing.T, ctx context.Context, env *checks.TargetEnv, fake *checktest.FakeSender) checks.VerifyResult {
	t.Helper()
	p := plan(t, ordersCandidate(), env)
	res, err := checks.RunVerify(ctx, bola.New(), ordersCandidate(), env, p, fake)
	if err != nil {
		t.Fatalf("RunVerify: %v", err)
	}
	if len(res.Violations) > 0 {
		t.Fatalf("plan violations: %v", res.Violations)
	}
	return res
}

func sentIndexes(fake *checktest.FakeSender) []int {
	var out []int
	for _, r := range fake.Recorded() {
		out = append(out, r.PlanIndex)
	}
	return out
}

func TestVerifySkipsAfterBaselineFailure(t *testing.T) {
	env := threeUserEnv()
	p := plan(t, ordersCandidate(), env)
	responses := script(t, p, vulnerableTarget)
	// Requests 8-11 target victim userB; its baseline (8) fails.
	if p[8].AuthCtx != "userB" || !strings.HasSuffix(p[8].URL, "/2001") {
		t.Fatalf("plan entry 8 = %+v, want userB's baseline", p[8])
	}
	responses[8] = checktest.ScriptedResponse{StatusCode: http.StatusNotFound, Body: []byte(`{"error":"not_found"}`)}
	fake := checktest.NewFakeSender(responses)

	res := runVerify(t, t.Context(), env, fake)
	if got, want := sentIndexes(fake), []int{0, 1, 2, 3, 4, 5, 6, 7, 8}; !slices.Equal(got, want) {
		t.Errorf("sent plan indexes = %v, want %v", got, want)
	}
	if res.Verdict != checks.VerdictVulnerable {
		t.Errorf("verdict = %s, want vulnerable (victims admin and userA are exposed)\n%s", res.Verdict, res.Evidence.Reasoning)
	}
	if !strings.Contains(res.Evidence.Reasoning, "被害者 userB（order 2001）: ベースライン 404 無効 / admin 未送信 不明 / userA 未送信 不明 / anonymous 未送信 不明") {
		t.Errorf("reasoning does not show the skipped victim:\n%s", res.Evidence.Reasoning)
	}
}

func TestVerifyCancel(t *testing.T) {
	env := threeUserEnv()
	p := plan(t, ordersCandidate(), env)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	responses := script(t, p, vulnerableTarget)
	second := responses[1]
	responses[1] = checktest.ScriptedResponse{Handle: func(context.Context, *http.Request) (*http.Response, error) {
		cancel()
		return &http.Response{StatusCode: second.StatusCode, Header: http.Header{}, Body: http.NoBody}, nil
	}}
	fake := checktest.NewFakeSender(responses)

	res := runVerify(t, ctx, env, fake)
	if fake.Calls() != 2 {
		t.Errorf("sends = %d, want 2", fake.Calls())
	}
	if res.Verdict != checks.VerdictInconclusive || !strings.Contains(res.Evidence.Reasoning, "キャンセル") {
		t.Errorf("verdict = %s, want inconclusive after cancellation\n%s", res.Verdict, res.Evidence.Reasoning)
	}
}

func TestVerifySendErrors(t *testing.T) {
	env := threeUserEnv()
	p := plan(t, ordersCandidate(), env)

	t.Run("露出があれば送信エラーがあっても vulnerable", func(t *testing.T) {
		responses := script(t, p, vulnerableTarget)
		for i, pr := range p {
			if pr.AuthCtx == "admin" && i != 0 {
				responses[i] = checktest.ScriptedResponse{Err: context.DeadlineExceeded}
			}
		}
		fake := checktest.NewFakeSender(responses)
		res := runVerify(t, t.Context(), env, fake)
		if fake.Calls() != len(p) {
			t.Errorf("sends = %d, want all %d", fake.Calls(), len(p))
		}
		if res.Verdict != checks.VerdictVulnerable || !strings.Contains(res.Evidence.Reasoning, "admin 送信エラー(timeout) 不明") {
			t.Errorf("verdict = %s\n%s", res.Verdict, res.Evidence.Reasoning)
		}
	})

	t.Run("拒否と送信エラーだけなら inconclusive", func(t *testing.T) {
		responses := script(t, p, fixedTarget)
		for i, pr := range p {
			if pr.AuthCtx == "userA" && !strings.HasSuffix(pr.URL, "/1001") {
				responses[i] = checktest.ScriptedResponse{Err: errors.New("connection reset")}
			}
		}
		fake := checktest.NewFakeSender(responses)
		res := runVerify(t, t.Context(), env, fake)
		if fake.Calls() != len(p) {
			t.Errorf("sends = %d, want all %d", fake.Calls(), len(p))
		}
		if res.Verdict != checks.VerdictInconclusive || !strings.Contains(res.Evidence.Reasoning, "userA 送信エラー(network) 不明") {
			t.Errorf("verdict = %s\n%s", res.Verdict, res.Evidence.Reasoning)
		}
	})
}

// contractModel is the model given to Propose in the contract kit: GET and
// HEAD order endpoints with a bola DataFlow each.
func contractModel(auth model.AuthStatus) *model.CanonicalModel {
	m := ordersModel()
	m.Endpoints[0].AuthRequired.Status = auth
	head := m.Endpoints[0]
	head.ID, head.Method = "HEAD /orders/{id}", model.MethodHead
	m.Endpoints = []model.Endpoint{m.Endpoints[0], head}
	m.Objects[0].IDParams = append(m.Objects[0].IDParams, model.EndpointParamRef{EndpointID: head.ID, Param: "id"})
	for _, ep := range m.Endpoints {
		m.DataFlows = append(m.DataFlows, model.DataFlow{
			Class: model.ClassBOLA, RuleID: "wk-bola-go-database-sql", EndpointID: ep.ID,
			Sink: model.SourceLocation{File: "main.go", Line: 147}, SinkKind: "db_fetch",
			Source: model.DataFlowSource{Kind: model.SourceKindPath, Name: "id"},
		})
	}
	return m
}

func selectEndpoint(id string) func([]checks.Candidate) (checks.Candidate, bool) {
	return func(cands []checks.Candidate) (checks.Candidate, bool) {
		for _, c := range cands {
			if c.Endpoint.ID == id {
				return c, true
			}
		}
		return checks.Candidate{}, false
	}
}

func TestContractKit(t *testing.T) {
	m := contractModel(model.AuthStatusRequired)
	newEnvFor := func(auth model.AuthStatus) func() *checks.TargetEnv {
		return func() *checks.TargetEnv {
			return newEnv("http://wk-target-go-echo-vulnerable:8080", contractModel(auth), threeUsers)
		}
	}
	getPlan := plan(t, ordersCandidate(), newEnvFor(model.AuthStatusRequired)())
	headCand := ordersCandidate()
	headCand.Endpoint.ID = "HEAD /orders/{id}"
	headPlan := plan(t, headCand, newEnvFor(model.AuthStatusRequired)())

	baselineFails := func(principal, id string) checktest.ScriptedResponse {
		if owners[id] == principal {
			return checktest.ScriptedResponse{StatusCode: http.StatusNotFound, Body: []byte(`{"error":"not_found"}`)}
		}
		return vulnerableTarget(principal, id)
	}
	public := func(_, id string) checktest.ScriptedResponse {
		return checktest.ScriptedResponse{StatusCode: http.StatusOK, Body: orderBody(id)}
	}
	anonymousOnly := func(principal, id string) checktest.ScriptedResponse {
		if principal == "anonymous" {
			return checktest.ScriptedResponse{StatusCode: http.StatusOK, Body: orderBody(id)}
		}
		return fixedTarget(principal, id)
	}
	head := func(principal, id string) checktest.ScriptedResponse {
		r := vulnerableTarget(principal, id)
		r.Body = nil
		return r
	}
	redirect := func(principal, id string) checktest.ScriptedResponse {
		if principal != "anonymous" && owners[id] != principal {
			return checktest.ScriptedResponse{StatusCode: http.StatusFound, Header: http.Header{"Location": {"/login"}}}
		}
		return fixedTarget(principal, id)
	}

	checktest.Run(t, bola.New(), checktest.Suite{
		Model:  m,
		NewEnv: newEnvFor(model.AuthStatusRequired),
		Scenarios: []checktest.Scenario{
			{Name: "vulnerable 相当", SelectCandidate: selectEndpoint(ordersEndpoint), Responses: script(t, getPlan, vulnerableTarget), ExpectedVerdict: checks.VerdictVulnerable},
			{Name: "fixed 相当", SelectCandidate: selectEndpoint(ordersEndpoint), Responses: script(t, getPlan, fixedTarget), ExpectedVerdict: checks.VerdictNotVulnerable},
			{Name: "ベースライン失敗", SelectCandidate: selectEndpoint(ordersEndpoint), Responses: script(t, getPlan, baselineFails), ExpectedVerdict: checks.VerdictInconclusive},
			{
				Name: "公開リソース（none）", SelectCandidate: selectEndpoint(ordersEndpoint), NewEnv: newEnvFor(model.AuthStatusNone),
				Responses: script(t, getPlan, public), ExpectedVerdict: checks.VerdictInconclusive,
			},
			{Name: "匿名で露出（required）", SelectCandidate: selectEndpoint(ordersEndpoint), Responses: script(t, getPlan, anonymousOnly), ExpectedVerdict: checks.VerdictVulnerable},
			{Name: "HEAD エンドポイント", SelectCandidate: selectEndpoint("HEAD /orders/{id}"), Responses: script(t, headPlan, head), ExpectedVerdict: checks.VerdictInconclusive},
			{Name: "302", SelectCandidate: selectEndpoint(ordersEndpoint), Responses: script(t, getPlan, redirect), ExpectedVerdict: checks.VerdictInconclusive},
		},
	})
}
