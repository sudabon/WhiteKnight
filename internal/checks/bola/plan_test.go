package bola_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/checks/bola"
	"github.com/sudabon/whiteknight/internal/model"
)

const ordersEndpoint = "GET /orders/{id}"

// ordersModel returns a model with GET /orders/{id} addressing the order type.
func ordersModel(params ...model.Param) *model.CanonicalModel {
	ep := model.Endpoint{
		ID: ordersEndpoint, Method: model.MethodGet, PathTemplate: "/orders/{id}",
		Params:       append([]model.Param{{Name: "id", In: model.ParamInPath, Type: model.TypeString, Required: true}}, params...),
		AuthRequired: model.AuthRequirement{Status: model.AuthStatusRequired, Origin: model.AuthOriginOperation},
	}
	return &model.CanonicalModel{
		Endpoints: []model.Endpoint{ep},
		Objects: []model.ObjectType{{
			Kind: "order", IDParams: []model.EndpointParamRef{{EndpointID: ordersEndpoint, Param: "id"}},
			IDField: "id", OwnerFields: []string{"owner"},
		}},
	}
}

func ordersCandidate() checks.Candidate {
	return checks.Candidate{
		Class: model.ClassBOLA, Endpoint: model.EndpointRef{ID: ordersEndpoint},
		SourceRef: &model.SourceLocation{File: "main.go", Line: 147}, Rationale: "r",
		Tentative: model.SeverityHigh, Discriminator: "id",
	}
}

// hints maps context names to their order ID hints.
type hints map[string][]string

func newEnv(base string, m *model.CanonicalModel, h hints) *checks.TargetEnv {
	u, err := url.Parse(base)
	if err != nil {
		panic(err)
	}
	env := &checks.TargetEnv{BaseURL: u, Model: m}
	for _, name := range sortedNames(h) {
		env.AuthContexts = append(env.AuthContexts, checks.AuthContextInfo{
			Name: name, CredentialHeaders: []string{"Authorization"},
			KnownObjectIDs: map[string][]string{"order": append([]string(nil), h[name]...)},
		})
	}
	return env
}

func sortedNames(h hints) []string { return slices.Sorted(maps.Keys(h)) }

var threeUsers = hints{"userA": {"1001", "1002"}, "userB": {"2001", "2002"}, "admin": {"3001"}}

func plan(t *testing.T, c checks.Candidate, env *checks.TargetEnv) []checks.PlannedRequest {
	t.Helper()
	p, err := bola.New().Plan(t.Context(), c, env)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	return p
}

func TestPlanLayout(t *testing.T) {
	env := newEnv("http://wk-target-go-echo-vulnerable:8080", ordersModel(), threeUsers)
	got := plan(t, ordersCandidate(), env)

	type entry struct{ principal, path, note string }
	want := []entry{
		{"admin", "/orders/3001", "[ベースライン] admin が自身の order 3001 を取得"},
		{"userA", "/orders/3001", "[他主体] userA が admin 所有の order 3001 を要求"},
		{"userB", "/orders/3001", "[他主体] userB が admin 所有の order 3001 を要求"},
		{"anonymous", "/orders/3001", "[匿名] 資格情報なしで admin 所有の order 3001 を要求"},
		{"userA", "/orders/1001", "[ベースライン] userA が自身の order 1001 を取得"},
		{"admin", "/orders/1001", "[他主体] admin が userA 所有の order 1001 を要求"},
		{"userB", "/orders/1001", "[他主体] userB が userA 所有の order 1001 を要求"},
		{"anonymous", "/orders/1001", "[匿名] 資格情報なしで userA 所有の order 1001 を要求"},
		{"userB", "/orders/2001", "[ベースライン] userB が自身の order 2001 を取得"},
		{"admin", "/orders/2001", "[他主体] admin が userB 所有の order 2001 を要求"},
		{"userA", "/orders/2001", "[他主体] userA が userB 所有の order 2001 を要求"},
		{"anonymous", "/orders/2001", "[匿名] 資格情報なしで userB 所有の order 2001 を要求"},
	}
	if len(got) != len(want) {
		t.Fatalf("plan has %d requests, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		pr := got[i]
		if pr.AuthCtx != w.principal || pr.URL != "http://wk-target-go-echo-vulnerable:8080"+w.path || pr.Note != w.note {
			t.Errorf("request %d = %s %s %q, want %s %s %q", i, pr.AuthCtx, pr.URL, pr.Note, w.principal, w.path, w.note)
		}
		if pr.Method != "GET" || len(pr.Body) != 0 || len(pr.Headers) != 0 {
			t.Errorf("request %d = %s with body %q and headers %v, want GET without body or headers", i, pr.Method, pr.Body, pr.Headers)
		}
	}
}

func TestPlanNotPlannable(t *testing.T) {
	deleteModel := ordersModel()
	deleteModel.Endpoints[0].ID, deleteModel.Endpoints[0].Method = "DELETE /orders/{id}", model.MethodDelete
	deleteModel.Objects[0].IDParams[0].EndpointID = "DELETE /orders/{id}"
	deleteCand := ordersCandidate()
	deleteCand.Endpoint.ID = "DELETE /orders/{id}"
	otherParam := ordersCandidate()
	otherParam.Discriminator = "ref"

	tests := []struct {
		name string
		cand checks.Candidate
		env  *checks.TargetEnv
		want []string
	}{
		{"ID ヒントを持つ主体が足りない", ordersCandidate(), newEnv("http://t", ordersModel(), hints{"userA": {"1001"}, "userB": nil}), []string{"order", "userA", "2つ未満"}},
		{"認証コンテキストが未登録", ordersCandidate(), newEnv("http://t", ordersModel(), nil), []string{"order", "該当: なし"}},
		{"書き込み系メソッド", deleteCand, newEnv("http://t", deleteModel, threeUsers), []string{"DELETE", "副作用"}},
		{"種別が無い", otherParam, newEnv("http://t", ordersModel(), threeUsers), []string{"`ref`", ordersEndpoint}},
		{"共有 ID しか無い", ordersCandidate(), newEnv("http://t", ordersModel(), hints{"userA": {"5001"}, "userB": {"5001"}}), []string{"order", "userA, userB", "共有されていない"}},
		{
			"必須クエリパラメータの値が無い", ordersCandidate(),
			newEnv("http://t", ordersModel(model.Param{Name: "version", In: model.ParamInQuery, Required: true}), threeUsers),
			[]string{"`version`", "query"},
		},
		{
			"必須ヘッダの値が無い", ordersCandidate(),
			newEnv("http://t", ordersModel(model.Param{Name: "X-Tenant", In: model.ParamInHeader, Required: true}), threeUsers),
			[]string{"`X-Tenant`", "header"},
		},
		{
			"例示値がオブジェクト", ordersCandidate(),
			newEnv("http://t", ordersModel(model.Param{Name: "filter", In: model.ParamInQuery, Required: true, Example: json.RawMessage(`{"a":1}`)}), threeUsers),
			[]string{"`filter`", "query"},
		},
		{
			"必須 Cookie", ordersCandidate(),
			newEnv("http://t", ordersModel(model.Param{Name: "session", In: model.ParamInCookie, Required: true, Example: json.RawMessage(`"s"`)}), threeUsers),
			[]string{"`session`", "cookie"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := bola.New().Plan(t.Context(), tt.cand, tt.env)
			var np *checks.NotPlannableError
			if !errors.As(err, &np) || got != nil {
				t.Fatalf("Plan = %+v, %v; want a NotPlannableError and no requests", got, err)
			}
			for _, part := range tt.want {
				if !strings.Contains(np.Reason, part) {
					t.Errorf("reason %q does not contain %q", np.Reason, part)
				}
			}
			_, again := bola.New().Plan(t.Context(), tt.cand, tt.env)
			if again == nil || again.Error() != err.Error() {
				t.Errorf("reason is not stable: %q then %v", err, again)
			}
		})
	}
}

func TestPlanEscaping(t *testing.T) {
	env := newEnv("http://t:8080/api/", ordersModel(), hints{"userA": {"a/b"}, "userB": {"x y"}})
	got := plan(t, ordersCandidate(), env)
	if got[0].URL != "http://t:8080/api/orders/a%2Fb" || got[4].URL != "http://t:8080/api/orders/x%20y" {
		t.Fatalf("URLs = %q, %q", got[0].URL, got[4].URL)
	}
	req, err := checks.NewRequest(t.Context(), got[0])
	if err != nil {
		t.Fatal(err)
	}
	if req.URL.EscapedPath() != "/api/orders/a%2Fb" {
		t.Errorf("request path = %q, want one segment a%%2Fb", req.URL.EscapedPath())
	}
}

func TestPlanSharedIDs(t *testing.T) {
	env := newEnv("http://t", ordersModel(), hints{"userA": {"5001", "1001"}, "userB": {"5001", "2001"}})
	got := plan(t, ordersCandidate(), env)
	if len(got) != 6 || got[0].URL != "http://t/orders/1001" || got[3].URL != "http://t/orders/2001" {
		t.Fatalf("plan = %+v, want victims userA 1001 and userB 2001", got)
	}

	// A context whose hints are all shared only takes part as another principal.
	env = newEnv("http://t", ordersModel(), hints{"userA": {"5001"}, "userB": {"5001", "2001"}})
	got = plan(t, ordersCandidate(), env)
	if len(got) != 3 || got[0].AuthCtx != "userB" || got[1].AuthCtx != "userA" || got[2].AuthCtx != "anonymous" {
		t.Fatalf("plan = %+v, want only victim userB", got)
	}
}

func TestPlanEligibleCap(t *testing.T) {
	h := hints{}
	for i := range 7 {
		h[fmt.Sprintf("user%d", i)] = []string{fmt.Sprintf("%d", 100+i)}
	}
	got := plan(t, ordersCandidate(), newEnv("http://t", ordersModel(), h))
	if len(got) != 30 {
		t.Fatalf("plan has %d requests, want 30", len(got))
	}
	for _, pr := range got {
		if pr.AuthCtx == "user5" || pr.AuthCtx == "user6" || strings.Contains(pr.URL, "/105") || strings.Contains(pr.URL, "/106") {
			t.Errorf("request %+v uses a context beyond the first five", pr)
		}
	}
}

func TestPlanRequestParts(t *testing.T) {
	m := ordersModel(
		model.Param{Name: "z", In: model.ParamInQuery, Required: true, Example: json.RawMessage(`3`)},
		model.Param{Name: "a", In: model.ParamInQuery, Required: true, Example: json.RawMessage(`"x&y"`)},
		model.Param{Name: "opt", In: model.ParamInQuery, Example: json.RawMessage(`"o"`)},
		model.Param{Name: "Authorization", In: model.ParamInHeader, Required: true},
		model.Param{Name: "x-api-key", In: model.ParamInHeader, Required: true},
		model.Param{Name: "X-Flag", In: model.ParamInHeader, Required: true, Example: json.RawMessage(`true`)},
	)
	// A nested path: the shop parameter takes the victim's first shop hint, or the example.
	m.Endpoints[0].ID, m.Endpoints[0].PathTemplate = "GET /shops/{shop}/orders/{id}", "/shops/{shop}/orders/{id}"
	m.Endpoints[0].Params = append([]model.Param{{Name: "shop", In: model.ParamInPath, Required: true, Example: json.RawMessage(`"main"`)}}, m.Endpoints[0].Params...)
	m.Objects[0].IDParams[0].EndpointID = m.Endpoints[0].ID
	m.Objects = append(m.Objects, model.ObjectType{Kind: "shop", IDParams: []model.EndpointParamRef{{EndpointID: m.Endpoints[0].ID, Param: "shop"}}})
	c := ordersCandidate()
	c.Endpoint.ID = m.Endpoints[0].ID

	env := newEnv("http://t", m, hints{"userA": {"1001"}, "userB": {"2001"}})
	env.AuthContexts[0].CredentialHeaders = []string{"X-API-Key"}
	env.AuthContexts[1].KnownObjectIDs["shop"] = []string{"s2"}
	got := plan(t, c, env)
	if got[0].URL != "http://t/shops/main/orders/1001?a=x%26y&z=3" || got[3].URL != "http://t/shops/s2/orders/2001?a=x%26y&z=3" {
		t.Errorf("URLs = %q, %q", got[0].URL, got[3].URL)
	}
	for _, pr := range got {
		if len(pr.Headers) != 1 || pr.Headers["X-Flag"] != "true" {
			t.Errorf("headers = %v, want only X-Flag: true", pr.Headers)
		}
	}
}

func TestPlanThroughFramework(t *testing.T) {
	newTargetEnv := func() *checks.TargetEnv {
		return newEnv("http://wk-target-go-echo-vulnerable:8080", ordersModel(), threeUsers)
	}
	var first []byte
	for i := range 5 {
		p, err := checks.RunPlan(t.Context(), bola.New(), ordersCandidate(), newTargetEnv())
		if err != nil {
			t.Fatalf("RunPlan: %v", err)
		}
		for _, pr := range p {
			for name := range pr.Headers {
				if strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "Cookie") {
					t.Errorf("planned request carries %s", name)
				}
			}
			if len(pr.Body) != 0 || strings.Contains(pr.URL+pr.Note, "{{auth:") {
				t.Errorf("planned request %+v carries a body or an auth marker", pr)
			}
		}
		canon, err := checks.CanonicalPlan(p)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = canon
		} else if !bytes.Equal(canon, first) {
			t.Fatalf("CanonicalPlan differs on run %d", i)
		}
	}

	_, err := checks.RunPlan(t.Context(), bola.New(), ordersCandidate(), newEnv("http://t", ordersModel(), hints{"userA": {"1"}}))
	var np *checks.NotPlannableError
	if !errors.As(err, &np) {
		t.Errorf("RunPlan error = %v, want a NotPlannableError", err)
	}
}
