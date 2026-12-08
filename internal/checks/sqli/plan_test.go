package sqli

import (
	"bytes"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/model"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", raw, err)
	}
	return u
}

func mustCheck(t *testing.T, cfg config.SQLi) *Check {
	t.Helper()
	chk, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return chk
}

func makeCandidate(endpointID, discriminator string) checks.Candidate {
	return checks.Candidate{
		Class:         model.ClassInjection,
		Endpoint:      model.EndpointRef{ID: endpointID},
		SourceRef:     &model.SourceLocation{File: "main.go", Line: 10},
		Rationale:     "test candidate",
		Tentative:     model.SeverityHigh,
		Discriminator: discriminator,
	}
}

func TestPlanNotPlannable(t *testing.T) {
	chk := mustCheck(t, config.DefaultSQLi())
	base := mustURL(t, "http://127.0.0.1:18081")

	cases := []struct {
		name     string
		ep       model.Endpoint
		disc     string
		authCtxs []checks.AuthContextInfo
		wantSub  string
	}{
		{
			name: "non_get_method",
			ep: model.Endpoint{
				ID:           "POST /orders",
				Method:       model.MethodPost,
				PathTemplate: "/orders",
				Params: []model.Param{
					{Name: "q", In: model.ParamInQuery, Type: model.TypeString, Required: true},
				},
			},
			disc:    "query:q",
			wantSub: "副作用",
		},
		{
			name: "header_param",
			ep: model.Endpoint{
				ID:           "GET /products",
				Method:       model.MethodGet,
				PathTemplate: "/products",
				Params: []model.Param{
					{Name: "X-Cat", In: model.ParamInHeader, Type: model.TypeString},
				},
			},
			disc:    "header:X-Cat",
			wantSub: "対象外",
		},
		{
			name: "cookie_param",
			ep: model.Endpoint{
				ID:           "GET /products",
				Method:       model.MethodGet,
				PathTemplate: "/products",
				Params: []model.Param{
					{Name: "sid", In: model.ParamInCookie, Type: model.TypeString},
				},
			},
			disc:    "cookie:sid",
			wantSub: "対象外",
		},
		{
			name: "body_param",
			ep: model.Endpoint{
				ID:           "GET /products",
				Method:       model.MethodGet,
				PathTemplate: "/products",
				Params: []model.Param{
					{Name: "filter", In: model.ParamInBody, Type: model.TypeString},
				},
			},
			disc:    "body:filter",
			wantSub: "対象外",
		},
		{
			name: "array_param_type",
			ep: model.Endpoint{
				ID:           "GET /products",
				Method:       model.MethodGet,
				PathTemplate: "/products",
				Params: []model.Param{
					{Name: "tags", In: model.ParamInQuery, Type: model.TypeArray},
				},
			},
			disc:    "query:tags",
			wantSub: "配列・オブジェクト",
		},
		{
			name: "object_param_type",
			ep: model.Endpoint{
				ID:           "GET /products",
				Method:       model.MethodGet,
				PathTemplate: "/products",
				Params: []model.Param{
					{Name: "filter", In: model.ParamInQuery, Type: model.TypeObject},
				},
			},
			disc:    "query:filter",
			wantSub: "配列・オブジェクト",
		},
		{
			name: "auth_required_without_non_anonymous_context",
			ep: model.Endpoint{
				ID:           "GET /orders/{id}",
				Method:       model.MethodGet,
				PathTemplate: "/orders/{id}",
				Params: []model.Param{
					{Name: "id", In: model.ParamInPath, Type: model.TypeInteger, Required: true},
				},
				AuthRequired: model.AuthRequirement{Status: model.AuthStatusRequired},
			},
			disc:     "path:id",
			authCtxs: []checks.AuthContextInfo{{Name: "anonymous"}},
			wantSub:  "非匿名の認証コンテキスト",
		},
		{
			name: "auth_inferred_required_without_context",
			ep: model.Endpoint{
				ID:           "GET /orders/{id}",
				Method:       model.MethodGet,
				PathTemplate: "/orders/{id}",
				Params: []model.Param{
					{Name: "id", In: model.ParamInPath, Type: model.TypeInteger, Required: true},
				},
				AuthRequired: model.AuthRequirement{Status: model.AuthStatusUnspecified},
				AuthInferred: &model.InferredAuth{Status: model.AuthStatusRequired, Origin: model.AuthOriginLLM},
			},
			disc:    "path:id",
			wantSub: "非匿名の認証コンテキスト",
		},
		{
			name: "other_required_cookie_param",
			ep: model.Endpoint{
				ID:           "GET /products/search",
				Method:       model.MethodGet,
				PathTemplate: "/products/search",
				Params: []model.Param{
					{Name: "category", In: model.ParamInQuery, Type: model.TypeString, Required: true},
					{Name: "session", In: model.ParamInCookie, Type: model.TypeString, Required: true},
				},
			},
			disc:    "query:category",
			wantSub: "cookie",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := &checks.TargetEnv{
				BaseURL:      base,
				Model:        &model.CanonicalModel{Endpoints: []model.Endpoint{tc.ep}},
				AuthContexts: tc.authCtxs,
			}
			plan, err := checks.RunPlan(t.Context(), chk, makeCandidate(tc.ep.ID, tc.disc), env)
			if len(plan) != 0 {
				t.Errorf("got %d planned requests, want 0", len(plan))
			}
			var np *checks.NotPlannableError
			if !errors.As(err, &np) {
				t.Fatalf("err = %v (%T), want *checks.NotPlannableError", err, err)
			}
			if !strings.Contains(np.Reason, tc.wantSub) {
				t.Errorf("NotPlannableError reason %q does not contain %q", np.Reason, tc.wantSub)
			}
		})
	}

	t.Run("validator_violation_aborts_entire_plan", func(t *testing.T) {
		badCheck := mustCheck(t, config.DefaultSQLi())
		badCheck.fragmentBuilder = func(role probeRole, ctx injectContext, dialect string, delay int) (string, error) {
			if role == roleBoolFalse {
				return "'; DROP TABLE products", nil
			}
			return buildFragment(role, ctx, dialect, delay)
		}
		ep := model.Endpoint{
			ID:           "GET /products/search",
			Method:       model.MethodGet,
			PathTemplate: "/products/search",
			Params: []model.Param{
				{Name: "category", In: model.ParamInQuery, Type: model.TypeString, Required: true, Example: []byte(`"books"`)},
			},
		}
		env := &checks.TargetEnv{BaseURL: base, Model: &model.CanonicalModel{Endpoints: []model.Endpoint{ep}}}
		plan, err := checks.RunPlan(t.Context(), badCheck, makeCandidate(ep.ID, "query:category"), env)
		if len(plan) != 0 {
			t.Fatalf("expected 0 requests on validator violation, got %d", len(plan))
		}
		var np *checks.NotPlannableError
		if !errors.As(err, &np) {
			t.Fatalf("err = %v, want *checks.NotPlannableError", err)
		}
	})
}

func TestPlanBaseValue(t *testing.T) {
	chk := mustCheck(t, config.DefaultSQLi())
	base := mustURL(t, "http://127.0.0.1:18081")

	t.Run("unsafe_example_falls_back_to_default_1", func(t *testing.T) {
		for _, unsafeExample := range []string{`"books'; DROP TABLE x"`, `"` + strings.Repeat("a", 65) + `"`} {
			ep := model.Endpoint{
				ID:           "GET /products/search",
				Method:       model.MethodGet,
				PathTemplate: "/products/search",
				Params: []model.Param{
					{Name: "category", In: model.ParamInQuery, Type: model.TypeString, Required: true, Example: []byte(unsafeExample)},
				},
			}
			env := &checks.TargetEnv{BaseURL: base, Model: &model.CanonicalModel{Endpoints: []model.Endpoint{ep}}}
			plan, err := checks.RunPlan(t.Context(), chk, makeCandidate(ep.ID, "query:category"), env)
			if err != nil {
				t.Fatalf("RunPlan: %v", err)
			}
			u, err := url.Parse(plan[0].URL)
			if err != nil {
				t.Fatal(err)
			}
			if got := u.Query().Get("category"); got != "1" {
				t.Errorf("baseline category = %q for unsafe example %s, want \"1\"", got, unsafeExample)
			}
		}
	})

	t.Run("other_required_params_filled_and_optional_excluded", func(t *testing.T) {
		ep := model.Endpoint{
			ID:           "GET /tenants/{tenant}/search",
			Method:       model.MethodGet,
			PathTemplate: "/tenants/{tenant}/search",
			Params: []model.Param{
				{Name: "tenant", In: model.ParamInPath, Type: model.TypeString, Required: true, Example: []byte(`"acme"`)},
				{Name: "category", In: model.ParamInQuery, Type: model.TypeString, Required: true, Example: []byte(`"books"`)},
				{Name: "locale", In: model.ParamInQuery, Type: model.TypeString, Required: true, Example: []byte(`"en"`)},
				{Name: "page", In: model.ParamInQuery, Type: model.TypeInteger, Required: true},
				{Name: "sort", In: model.ParamInQuery, Type: model.TypeString, Required: false, Example: []byte(`"asc"`)},
				{Name: "X-Req", In: model.ParamInHeader, Type: model.TypeString, Required: true, Example: []byte(`"v1"`)},
				{Name: "X-Opt", In: model.ParamInHeader, Type: model.TypeString, Required: false, Example: []byte(`"opt"`)},
			},
		}
		env := &checks.TargetEnv{BaseURL: base, Model: &model.CanonicalModel{Endpoints: []model.Endpoint{ep}}}
		plan, err := checks.RunPlan(t.Context(), chk, makeCandidate(ep.ID, "query:category"), env)
		if err != nil {
			t.Fatalf("RunPlan: %v", err)
		}
		u, err := url.Parse(plan[0].URL)
		if err != nil {
			t.Fatal(err)
		}
		if u.Path != "/tenants/acme/search" {
			t.Errorf("Path = %q, want /tenants/acme/search", u.Path)
		}
		q := u.Query()
		if q.Get("category") != "books" || q.Get("locale") != "en" || q.Get("page") != "1" {
			t.Errorf("query = %v, want category=books locale=en page=1", q)
		}
		if q.Has("sort") {
			t.Errorf("optional query param sort must not be included: %v", q)
		}
		if plan[0].Headers["X-Req"] != "v1" {
			t.Errorf("required header X-Req = %q, want v1", plan[0].Headers["X-Req"])
		}
		if _, hasOpt := plan[0].Headers["X-Opt"]; hasOpt {
			t.Errorf("optional header X-Opt must not be included: %v", plan[0].Headers)
		}
	})
}

func TestPlanAuthContext(t *testing.T) {
	chk := mustCheck(t, config.DefaultSQLi())
	base := mustURL(t, "http://127.0.0.1:18081")

	t.Run("no_auth_uses_anonymous", func(t *testing.T) {
		ep := model.Endpoint{
			ID:           "GET /products/search",
			Method:       model.MethodGet,
			PathTemplate: "/products/search",
			Params: []model.Param{
				{Name: "category", In: model.ParamInQuery, Type: model.TypeString, Required: true, Example: []byte(`"books"`)},
			},
			AuthRequired: model.AuthRequirement{Status: model.AuthStatusNone, Origin: model.AuthOriginOperation},
		}
		env := &checks.TargetEnv{
			BaseURL: base,
			Model:   &model.CanonicalModel{Endpoints: []model.Endpoint{ep}},
			AuthContexts: []checks.AuthContextInfo{
				{Name: "userB"},
				{Name: "admin"},
			},
		}
		plan, err := checks.RunPlan(t.Context(), chk, makeCandidate(ep.ID, "query:category"), env)
		if err != nil {
			t.Fatalf("RunPlan: %v", err)
		}
		for i, req := range plan {
			if req.AuthCtx != "anonymous" {
				t.Errorf("req[%d].AuthCtx = %q, want anonymous", i, req.AuthCtx)
			}
		}
	})

	t.Run("auth_required_picks_first_sorted_non_anonymous", func(t *testing.T) {
		ep := model.Endpoint{
			ID:           "GET /orders/{id}",
			Method:       model.MethodGet,
			PathTemplate: "/orders/{id}",
			Params: []model.Param{
				{Name: "id", In: model.ParamInPath, Type: model.TypeInteger, Required: true, Example: []byte(`1001`)},
			},
			AuthRequired: model.AuthRequirement{Status: model.AuthStatusRequired, Origin: model.AuthOriginRoot},
		}
		env := &checks.TargetEnv{
			BaseURL: base,
			Model:   &model.CanonicalModel{Endpoints: []model.Endpoint{ep}},
			AuthContexts: []checks.AuthContextInfo{
				{Name: "userB"},
				{Name: "anonymous"},
				{Name: "admin"},
				{Name: "userA"},
			},
		}
		plan, err := checks.RunPlan(t.Context(), chk, makeCandidate(ep.ID, "path:id"), env)
		if err != nil {
			t.Fatalf("RunPlan: %v", err)
		}
		for i, req := range plan {
			if req.AuthCtx != "admin" {
				t.Errorf("req[%d].AuthCtx = %q, want admin", i, req.AuthCtx)
			}
		}
	})
}

func TestPlanStructure(t *testing.T) {
	chk := mustCheck(t, config.DefaultSQLi())
	base := mustURL(t, "http://127.0.0.1:18081")

	t.Run("string_example_books_yields_18_requests", func(t *testing.T) {
		ep := model.Endpoint{
			ID:           "GET /products/search",
			Method:       model.MethodGet,
			PathTemplate: "/products/search",
			Params: []model.Param{
				{Name: "category", In: model.ParamInQuery, Type: model.TypeString, Required: true, Example: []byte(`"books"`)},
			},
			AuthRequired: model.AuthRequirement{Status: model.AuthStatusNone},
		}
		env := &checks.TargetEnv{BaseURL: base, Model: &model.CanonicalModel{Endpoints: []model.Endpoint{ep}}}
		plan, err := checks.RunPlan(t.Context(), chk, makeCandidate(ep.ID, "query:category"), env)
		if err != nil {
			t.Fatalf("RunPlan: %v", err)
		}
		if len(plan) != 18 {
			t.Fatalf("len(plan) = %d, want 18 (9 boolean + 9 timing)", len(plan))
		}
		boolCount, timingCount := 0, 0
		for i, req := range plan {
			if strings.HasPrefix(req.Note, "[真偽]") {
				boolCount++
				if i >= 9 {
					t.Errorf("boolean probe at index %d appeared after timing stage", i)
				}
			} else if strings.HasPrefix(req.Note, "[時間差]") {
				timingCount++
				if i < 9 {
					t.Errorf("timing probe at index %d appeared during boolean stage", i)
				}
			} else {
				t.Errorf("unexpected note %q", req.Note)
			}
		}
		if boolCount != 9 || timingCount != 9 {
			t.Errorf("counts: boolean=%d timing=%d, want 9 and 9", boolCount, timingCount)
		}
		u, _ := url.Parse(plan[0].URL)
		if got := u.Query().Get("category"); got != "books" {
			t.Errorf("baseline category = %q, want books", got)
		}
	})

	t.Run("integer_example_adds_numeric_context", func(t *testing.T) {
		ep := model.Endpoint{
			ID:           "GET /orders/{id}",
			Method:       model.MethodGet,
			PathTemplate: "/orders/{id}",
			Params: []model.Param{
				{Name: "id", In: model.ParamInPath, Type: model.TypeInteger, Required: true, Example: []byte(`1001`)},
			},
			AuthRequired: model.AuthRequirement{Status: model.AuthStatusNone},
		}
		env := &checks.TargetEnv{BaseURL: base, Model: &model.CanonicalModel{Endpoints: []model.Endpoint{ep}}}
		plan, err := checks.RunPlan(t.Context(), chk, makeCandidate(ep.ID, "path:id"), env)
		if err != nil {
			t.Fatalf("RunPlan: %v", err)
		}
		// Boolean: 3 rounds × (1 baseline + 2 string + 2 numeric) = 15
		// Timing: 3 rounds × (1 baseline + 2 contexts × 2 dialects) = 15
		// Total = 30
		if len(plan) != 30 {
			t.Fatalf("len(plan) = %d, want 30 (15 boolean + 15 timing)", len(plan))
		}
		hasStringBool, hasNumericBool, hasStringPG, hasNumericMySQL := false, false, false, false
		for _, req := range plan {
			if strings.Contains(req.Note, "[真偽]") && strings.Contains(req.Note, "context=string") {
				hasStringBool = true
			}
			if strings.Contains(req.Note, "[真偽]") && strings.Contains(req.Note, "context=numeric") {
				hasNumericBool = true
			}
			if strings.Contains(req.Note, "[時間差]") && strings.Contains(req.Note, "context=string") && strings.Contains(req.Note, "dialect=postgresql") {
				hasStringPG = true
			}
			if strings.Contains(req.Note, "[時間差]") && strings.Contains(req.Note, "context=numeric") && strings.Contains(req.Note, "dialect=mysql") {
				hasNumericMySQL = true
			}
		}
		if !hasStringBool || !hasNumericBool || !hasStringPG || !hasNumericMySQL {
			t.Errorf("missing expected context/dialect probes: strBool=%t numBool=%t strPG=%t numMySQL=%t",
				hasStringBool, hasNumericBool, hasStringPG, hasNumericMySQL)
		}
	})
}

func TestPlanDialectSubset(t *testing.T) {
	cfg := config.DefaultSQLi()
	cfg.Dialects = []string{config.SQLiDialectPostgreSQL}
	chk := mustCheck(t, cfg)
	base := mustURL(t, "http://127.0.0.1:18081")

	ep := model.Endpoint{
		ID:           "GET /products/search",
		Method:       model.MethodGet,
		PathTemplate: "/products/search",
		Params: []model.Param{
			{Name: "category", In: model.ParamInQuery, Type: model.TypeString, Required: true, Example: []byte(`"books"`)},
		},
	}
	env := &checks.TargetEnv{BaseURL: base, Model: &model.CanonicalModel{Endpoints: []model.Endpoint{ep}}}
	plan, err := checks.RunPlan(t.Context(), chk, makeCandidate(ep.ID, "query:category"), env)
	if err != nil {
		t.Fatalf("RunPlan: %v", err)
	}
	// Boolean: 3×(1+2)=9, Timing: 3×(1+1)=6 -> total 15
	if len(plan) != 15 {
		t.Fatalf("len(plan) = %d, want 15", len(plan))
	}
	for i, req := range plan {
		if strings.Contains(req.Note, "mysql") || strings.Contains(strings.ToUpper(req.URL), "SLEEP") && !strings.Contains(strings.ToUpper(req.URL), "PG_SLEEP") {
			t.Errorf("req[%d] unexpectedly contains MySQL dialect: note=%q url=%q", i, req.Note, req.URL)
		}
	}
}

func TestPlanCanonicalStable(t *testing.T) {
	chk := mustCheck(t, config.DefaultSQLi())
	cand := makeCandidate("GET /products/search", "query:category")

	makeEnv := func() *checks.TargetEnv {
		return &checks.TargetEnv{
			BaseURL: mustURL(t, "http://127.0.0.1:18081"),
			Model: &model.CanonicalModel{
				Endpoints: []model.Endpoint{
					{
						ID:           "GET /products/search",
						Method:       model.MethodGet,
						PathTemplate: "/products/search",
						Params: []model.Param{
							{Name: "category", In: model.ParamInQuery, Type: model.TypeString, Required: true, Example: []byte(`"books"`)},
							{Name: "locale", In: model.ParamInQuery, Type: model.TypeString, Required: true, Example: []byte(`"ja"`)},
							{Name: "X-Client", In: model.ParamInHeader, Type: model.TypeString, Required: true, Example: []byte(`"web"`)},
						},
						AuthRequired: model.AuthRequirement{Status: model.AuthStatusRequired},
					},
				},
			},
			AuthContexts: []checks.AuthContextInfo{
				{Name: "userB"},
				{Name: "userA"},
			},
		}
	}

	var first []byte
	for i := range 10 {
		plan, err := checks.RunPlan(t.Context(), chk, cand, makeEnv())
		if err != nil {
			t.Fatalf("iter %d RunPlan: %v", i, err)
		}
		canon, err := checks.CanonicalPlan(plan)
		if err != nil {
			t.Fatalf("iter %d CanonicalPlan: %v", i, err)
		}
		if i == 0 {
			first = canon
		} else if !bytes.Equal(canon, first) {
			t.Fatalf("iter %d CanonicalPlan bytes differ from iter 0", i)
		}
	}
}
