package static_test

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/static"
)

func TestNormalizePath(t *testing.T) {
	cases := []struct {
		raw        string
		wantNorm   string
		wantParams []string
		wantErr    bool
	}{
		{"/orders/:id", "/orders/{}", []string{"id"}, false},
		{"/orders/:id(\\d+)", "/orders/{}", []string{"id"}, false},
		{"/orders/{orderId}", "/orders/{}", []string{"orderId"}, false},
		{"/files/{path...}", "/files/{}", []string{"path"}, false},
		{"/orders/{id:int}", "/orders/{}", []string{"id"}, false},
		{"/orders/<id>", "/orders/{}", []string{"id"}, false},
		{"/orders/<int:order_id>", "/orders/{}", []string{"order_id"}, false},
		{"/orders/:id/", "/orders/{}", []string{"id"}, false},
		{"/", "/", nil, false},
		{"/Orders/:id", "/Orders/{}", []string{"id"}, false},
		{"/orders/:id.json", "/orders/{}.json", []string{"id"}, false},
		{"/orders/:id?", "", nil, true},
		{"/files/*", "", nil, true},
		{"/orders/(a|b)", "", nil, true},
	}
	for _, tc := range cases {
		norm, params, err := static.NormalizePath(tc.raw)
		if (err != nil) != tc.wantErr {
			t.Errorf("NormalizePath(%q) err=%v, wantErr=%t", tc.raw, err, tc.wantErr)
			continue
		}
		if tc.wantErr {
			continue
		}
		if norm != tc.wantNorm || !slices.Equal(params, tc.wantParams) {
			t.Errorf("NormalizePath(%q) = (%q, %v), want (%q, %v)", tc.raw, norm, params, tc.wantNorm, tc.wantParams)
		}
	}
}

func TestMatchEndpoints(t *testing.T) {
	t.Run("echo_colon_to_openapi_brace_with_param_map", func(t *testing.T) {
		m := &model.CanonicalModel{
			Endpoints: []model.Endpoint{
				{ID: "GET /orders/{orderId}", Method: "GET", PathTemplate: "/orders/{orderId}"},
			},
		}
		routes := []static.Route{
			{Framework: "echo", Method: "GET", RawPath: "/orders/:id", RegFile: "main.go", RegLine: 10},
		}
		matched, warnings := static.MatchEndpoints(m, routes)
		if len(warnings) != 0 {
			t.Fatalf("unexpected warnings: %+v", warnings)
		}
		if matched[0].EndpointID != "GET /orders/{orderId}" || matched[0].MatchKind != static.MatchKindExact {
			t.Fatalf("matched[0] = %+v", matched[0])
		}
		wantMap := map[string]string{"id": "orderId"}
		if !maps.Equal(matched[0].ParamMap, wantMap) {
			t.Errorf("ParamMap = %v, want %v", matched[0].ParamMap, wantMap)
		}
	})

	t.Run("flask_typed_param_default_get", func(t *testing.T) {
		m := &model.CanonicalModel{
			Endpoints: []model.Endpoint{
				{ID: "GET /orders/{id}", Method: "GET", PathTemplate: "/orders/{id}"},
			},
		}
		routes := []static.Route{
			{Framework: "flask", Method: "GET", RawPath: "/orders/<int:order_id>", RegFile: "app.py", RegLine: 5},
		}
		matched, warnings := static.MatchEndpoints(m, routes)
		if len(warnings) != 0 || matched[0].EndpointID != "GET /orders/{id}" || matched[0].MatchKind != static.MatchKindExact {
			t.Fatalf("matched=%+v warnings=%+v", matched, warnings)
		}
		if matched[0].ParamMap["order_id"] != "id" {
			t.Errorf("ParamMap = %v, want order_id->id", matched[0].ParamMap)
		}
	})

	t.Run("servers_base_path_and_variable_default", func(t *testing.T) {
		m := &model.CanonicalModel{
			Servers: []model.Server{
				{
					URL:       "https://api.example.com/{ver}",
					Variables: []model.ServerVariable{{Name: "ver", Default: "v1"}},
				},
			},
			Endpoints: []model.Endpoint{
				{ID: "GET /orders/{id}", Method: "GET", PathTemplate: "/orders/{id}"},
			},
		}
		routes := []static.Route{
			{Framework: "echo", Method: "GET", RawPath: "/v1/orders/:id", RegFile: "main.go", RegLine: 12},
		}
		matched, warnings := static.MatchEndpoints(m, routes)
		if len(warnings) != 0 || matched[0].EndpointID != "GET /orders/{id}" || matched[0].MatchKind != static.MatchKindExact {
			t.Fatalf("matched=%+v warnings=%+v", matched, warnings)
		}
	})

	t.Run("unique_suffix_match", func(t *testing.T) {
		m := &model.CanonicalModel{
			Endpoints: []model.Endpoint{
				{ID: "GET /api/orders/{id}", Method: "GET", PathTemplate: "/api/orders/{id}"},
			},
		}
		routes := []static.Route{
			{Framework: "express", Method: "GET", RawPath: "/orders/:id", RegFile: "orders.ts", RegLine: 8},
		}
		matched, warnings := static.MatchEndpoints(m, routes)
		if len(warnings) != 0 || matched[0].EndpointID != "GET /api/orders/{id}" || matched[0].MatchKind != static.MatchKindSuffix {
			t.Fatalf("matched=%+v warnings=%+v", matched, warnings)
		}
	})

	t.Run("non_unique_suffix_match_unmapped", func(t *testing.T) {
		m := &model.CanonicalModel{
			Endpoints: []model.Endpoint{
				{ID: "GET /v1/orders/{id}", Method: "GET", PathTemplate: "/v1/orders/{id}"},
				{ID: "GET /admin/orders/{id}", Method: "GET", PathTemplate: "/admin/orders/{id}"},
			},
		}
		routes := []static.Route{
			{Framework: "express", Method: "GET", RawPath: "/orders/:id", RegFile: "orders.ts", RegLine: 8},
		}
		matched, warnings := static.MatchEndpoints(m, routes)
		if matched[0].EndpointID != "" {
			t.Fatalf("expected unmapped route on ambiguous suffix, got %+v", matched[0])
		}
		hasNotInOpenAPI := false
		for _, w := range warnings {
			if w.Code == static.WarnRouteNotInOpenAPI {
				hasNotInOpenAPI = true
			}
		}
		if !hasNotInOpenAPI {
			t.Errorf("expected route_not_in_openapi warning, got %+v", warnings)
		}
	})

	t.Run("method_specific_beats_wildcard", func(t *testing.T) {
		m := &model.CanonicalModel{
			Endpoints: []model.Endpoint{
				{ID: "GET /orders/{id}", Method: "GET", PathTemplate: "/orders/{id}"},
				{ID: "DELETE /orders/{id}", Method: "DELETE", PathTemplate: "/orders/{id}"},
			},
		}
		routes := []static.Route{
			{Framework: "express", Method: "GET", RawPath: "/orders/:id", RegFile: "app.ts", RegLine: 10, HandlerRef: "getOrder"},
			{Framework: "express", Method: "*", RawPath: "/orders/:id", RegFile: "app.ts", RegLine: 11, HandlerRef: "fallback"},
		}
		matched, warnings := static.MatchEndpoints(m, routes)
		if len(warnings) != 0 {
			t.Fatalf("unexpected warnings: %+v", warnings)
		}
		byEP := map[string]string{}
		for _, r := range matched {
			byEP[r.EndpointID] = r.HandlerRef
		}
		if byEP["GET /orders/{id}"] != "getOrder" || byEP["DELETE /orders/{id}"] != "fallback" {
			t.Errorf("mapping = %v, want GET->getOrder, DELETE->fallback", byEP)
		}
	})
}

func TestResolveHandler(t *testing.T) {
	t.Run("same_dir_selector_method", func(t *testing.T) {
		m := &model.CanonicalModel{
			Endpoints: []model.Endpoint{
				{ID: "GET /orders/{id}", Method: "GET", PathTemplate: "/orders/{id}"},
			},
		}
		routes := []static.Route{
			{Framework: "echo", Method: "GET", RawPath: "/orders/:id", RegFile: "api/routes.go", RegLine: 15, HandlerRef: "h.GetOrder", EndpointID: "GET /orders/{id}", MatchKind: static.MatchKindExact},
		}
		funcs := []static.FuncDef{
			{File: "api/handler.go", Name: "GetOrder", StartLine: 42, EndLine: 60},
		}
		resolved, warnings := static.ResolveHandlers(m, routes, funcs)
		if len(warnings) != 0 {
			t.Fatalf("unexpected warnings: %+v", warnings)
		}
		if m.Endpoints[0].Handler == nil || m.Endpoints[0].Handler.File != "api/handler.go" || m.Endpoints[0].Handler.Line != 42 {
			t.Fatalf("Handler = %+v, want api/handler.go:42", m.Endpoints[0].Handler)
		}
		if resolved[0].HandlerEndLine != 60 {
			t.Errorf("HandlerEndLine = %d, want 60", resolved[0].HandlerEndLine)
		}
		if strings.HasPrefix(m.Endpoints[0].Handler.File, "/") || strings.HasPrefix(m.Endpoints[0].Handler.File, "..") {
			t.Errorf("Handler.File must be relative: %q", m.Endpoints[0].Handler.File)
		}
	})

	t.Run("unresolved_handler_falls_back_to_registration", func(t *testing.T) {
		m := &model.CanonicalModel{
			Endpoints: []model.Endpoint{
				{ID: "GET /orders/{id}", Method: "GET", PathTemplate: "/orders/{id}"},
			},
		}
		routes := []static.Route{
			{Framework: "echo", Method: "GET", RawPath: "/orders/:id", RegFile: "routes.go", RegLine: 20, HandlerRef: "missingFunc", EndpointID: "GET /orders/{id}", MatchKind: static.MatchKindExact},
		}
		_, warnings := static.ResolveHandlers(m, routes, nil)
		if m.Endpoints[0].Handler == nil || m.Endpoints[0].Handler.File != "routes.go" || m.Endpoints[0].Handler.Line != 20 {
			t.Fatalf("Handler = %+v, want fallback routes.go:20", m.Endpoints[0].Handler)
		}
		if len(warnings) != 1 || warnings[0].Code != static.WarnHandlerUnresolved {
			t.Fatalf("warnings = %+v, want 1 handler_unresolved", warnings)
		}
	})

	t.Run("duplicate_registration_leaves_handler_empty_with_ambiguous_route", func(t *testing.T) {
		m := &model.CanonicalModel{
			Endpoints: []model.Endpoint{
				{ID: "GET /orders/{id}", Method: "GET", PathTemplate: "/orders/{id}"},
			},
		}
		routes := []static.Route{
			{Framework: "echo", Method: "GET", RawPath: "/orders/:id", RegFile: "a.go", RegLine: 10, HandlerRef: "h1"},
			{Framework: "echo", Method: "GET", RawPath: "/orders/:id", RegFile: "b.go", RegLine: 20, HandlerRef: "h2"},
		}
		matched, matchWarnings := static.MatchEndpoints(m, routes)
		_, _ = static.ResolveHandlers(m, matched, []static.FuncDef{
			{File: "a.go", Name: "h1", StartLine: 1, EndLine: 5},
			{File: "b.go", Name: "h2", StartLine: 1, EndLine: 5},
		})
		if m.Endpoints[0].Handler != nil {
			t.Fatalf("Handler = %+v, want nil on ambiguous_route", m.Endpoints[0].Handler)
		}
		var amb *static.Warning
		for i := range matchWarnings {
			if matchWarnings[i].Code == static.WarnAmbiguousRoute {
				amb = &matchWarnings[i]
			}
		}
		if amb == nil || !strings.Contains(amb.Message, "a.go:10") || !strings.Contains(amb.Message, "b.go:20") {
			t.Fatalf("expected ambiguous_route listing both routes, got %+v", matchWarnings)
		}
	})
}

func TestMappingWarnings(t *testing.T) {
	m := &model.CanonicalModel{
		Endpoints: []model.Endpoint{
			{ID: "GET /orders/{id}", Method: "GET", PathTemplate: "/orders/{id}"},
			{ID: "GET /reports", Method: "GET", PathTemplate: "/reports"},
		},
	}
	routes := []static.Route{
		{Framework: "echo", Method: "GET", RawPath: "/orders/:id", RegFile: "main.go", RegLine: 10},
		{Framework: "echo", Method: "POST", RawPath: "/internal/debug", RegFile: "main.go", RegLine: 11},
	}
	_, warnings := static.MatchEndpoints(m, routes)

	if len(m.Endpoints) != 2 {
		t.Fatalf("Endpoints count changed to %d, must remain 2", len(m.Endpoints))
	}

	var hasMissingHandler, hasNotInOpenAPI bool
	for _, w := range warnings {
		if w.Code == static.WarnEndpointWithoutHandler && w.EndpointID == "GET /reports" {
			hasMissingHandler = true
		}
		if w.Code == static.WarnRouteNotInOpenAPI && w.File == "main.go" && w.Line == 11 {
			hasNotInOpenAPI = true
		}
	}
	if !hasMissingHandler || !hasNotInOpenAPI {
		t.Errorf("expected both endpoint_without_handler and route_not_in_openapi, got %+v", warnings)
	}
}
