package normalize

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/sudabon/whiteknight/internal/model"
)

func equalJSON(t *testing.T, a, b any) bool {
	t.Helper()
	ja, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	jb, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(ja) == string(jb)
}

func mustAuthScheme(t *testing.T, m *model.CanonicalModel, name string) model.AuthScheme {
	t.Helper()
	for _, s := range m.AuthSchemes {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("auth scheme %q not found in %+v", name, m.AuthSchemes)
	return model.AuthScheme{}
}

const securityPaths = "paths:\n  /orders: {get: {responses: {'200': {description: ok}}}}\n"

func TestAuthSchemes_Bearer(t *testing.T) {
	m := mustNormalize(t, doc30(securityPaths+`components:
  securitySchemes:
    bearerAuth: {type: http, scheme: Bearer, bearerFormat: JWT}
    basicAuth: {type: http, scheme: basic}
`))
	want := model.AuthScheme{Name: "bearerAuth", Type: model.AuthTypeHTTP, Scheme: "bearer", BearerFormat: "JWT"}
	if got := mustAuthScheme(t, m, "bearerAuth"); !equalJSON(t, got, want) {
		t.Errorf("bearerAuth = %+v, want %+v", got, want)
	}
	if names := []string{m.AuthSchemes[0].Name, m.AuthSchemes[1].Name}; !slices.Equal(names, []string{"basicAuth", "bearerAuth"}) {
		t.Errorf("order = %v, want byte order", names)
	}
}

func TestAuthSchemes_APIKey(t *testing.T) {
	m := mustNormalize(t, doc30(securityPaths+`components:
  securitySchemes:
    apiKeyAuth: {type: apiKey, in: header, name: X-API-Key}
    cookieAuth: {type: apiKey, in: cookie, name: session}
`))
	want := model.AuthScheme{Name: "apiKeyAuth", Type: model.AuthTypeAPIKey, In: "header", ParamName: "X-API-Key"}
	if got := mustAuthScheme(t, m, "apiKeyAuth"); !equalJSON(t, got, want) {
		t.Errorf("apiKeyAuth = %+v, want %+v", got, want)
	}
}

func TestAuthSchemes_OAuth2Scopes(t *testing.T) {
	m := mustNormalize(t, doc30(securityPaths+`components:
  securitySchemes:
    oauth:
      type: oauth2
      flows:
        authorizationCode:
          authorizationUrl: https://auth.example.com/authorize
          tokenUrl: https://auth.example.com/token
          scopes: {orders:write: write orders, orders:read: read orders}
        clientCredentials:
          tokenUrl: https://auth.example.com/token
          scopes: {}
`))
	s := mustAuthScheme(t, m, "oauth")
	if s.Type != model.AuthTypeOAuth2 || len(s.Flows) != 2 {
		t.Fatalf("oauth = %+v", s)
	}
	flow := s.Flows[0]
	if flow.Type != "authorizationCode" || !slices.Equal(flow.Scopes, []string{"orders:read", "orders:write"}) ||
		flow.AuthorizationURL != "https://auth.example.com/authorize" || flow.TokenURL != "https://auth.example.com/token" {
		t.Errorf("authorizationCode flow = %+v", flow)
	}
	if s.Flows[1].Type != "clientCredentials" || s.Flows[1].Scopes != nil {
		t.Errorf("clientCredentials flow = %+v", s.Flows[1])
	}
}

func TestAuthSchemes_OpenIDConnectNotContacted(t *testing.T) {
	srv := newCountingServer(t)
	url := srv.URL + "/.well-known/openid-configuration"
	m := mustNormalize(t, doc30(securityPaths+`components:
  securitySchemes:
    oidc: {type: openIdConnect, openIdConnectUrl: '`+url+`'}
    mtls: {type: mutualTLS}
`))
	srv.assertUntouched(t)
	if s := mustAuthScheme(t, m, "oidc"); s.Type != model.AuthTypeOpenIDConnect || s.OpenIDConnectURL != url {
		t.Errorf("oidc = %+v, want the URL kept as a value", s)
	}
	if s := mustAuthScheme(t, m, "mtls"); s.Type != model.AuthTypeMutualTLS {
		t.Errorf("mtls = %+v", s)
	}
}

func TestAuthSchemes_Invalid(t *testing.T) {
	m := mustNormalize(t, doc30(securityPaths+`components:
  securitySchemes:
    noType: {scheme: bearer}
    unknown: {type: magic}
    badKey: {type: apiKey, in: body, name: k}
    noScheme: {type: http}
    noFlows: {type: oauth2}
    noURL: {type: openIdConnect}
    notMapping: just a string
    ok: {type: http, scheme: bearer}
`))
	if len(m.AuthSchemes) != 1 || m.AuthSchemes[0].Name != "ok" {
		t.Errorf("AuthSchemes = %+v, want only ok", m.AuthSchemes)
	}
	for _, name := range []string{"noType", "unknown", "badKey", "noScheme", "noFlows", "noURL", "notMapping"} {
		mustWarn(t, m, WarnSecuritySchemeInvalid, "#/components/securitySchemes/"+name)
	}
}

func TestAuthRequirement_OperationOverridesRoot(t *testing.T) {
	m := mustNormalize(t, doc30(`security: [{bearerAuth: []}]
paths:
  /orders:
    get:
      security: [{apiKeyAuth: []}]
      responses: {'200': {description: ok}}
    post: {responses: {'200': {description: ok}}}
components:
  securitySchemes:
    bearerAuth: {type: http, scheme: bearer}
    apiKeyAuth: {type: apiKey, in: header, name: X-API-Key}
`))
	got := mustEndpoint(t, m, "GET /orders").AuthRequired
	want := model.AuthRequirement{Status: model.AuthStatusRequired, Origin: model.AuthOriginOperation,
		Alternatives: [][]model.SchemeRequirement{{{Scheme: "apiKeyAuth"}}}}
	if !equalJSON(t, got, want) {
		t.Errorf("GET requirement = %+v, want %+v", got, want)
	}
	got = mustEndpoint(t, m, "POST /orders").AuthRequired
	want = model.AuthRequirement{Status: model.AuthStatusRequired, Origin: model.AuthOriginRoot,
		Alternatives: [][]model.SchemeRequirement{{{Scheme: "bearerAuth"}}}}
	if !equalJSON(t, got, want) {
		t.Errorf("POST requirement = %+v, want %+v", got, want)
	}
}

func TestAuthRequirement_ExplicitlyPublic(t *testing.T) {
	m := mustNormalize(t, doc30(`security: [{bearerAuth: []}]
paths:
  /health: {get: {security: [], responses: {'200': {description: ok}}}}
components:
  securitySchemes:
    bearerAuth: {type: http, scheme: bearer}
`))
	got := mustEndpoint(t, m, "GET /health").AuthRequired
	if got.Status != model.AuthStatusNone || got.Origin != model.AuthOriginOperation || got.Alternatives != nil {
		t.Errorf("requirement = %+v, want none from the operation", got)
	}
}

func TestAuthRequirement_Optional(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /items: {get: {security: [{}, {bearerAuth: []}], responses: {'200': {description: ok}}}}
components:
  securitySchemes:
    bearerAuth: {type: http, scheme: bearer}
`))
	got := mustEndpoint(t, m, "GET /items").AuthRequired
	if got.Status != model.AuthStatusOptional || len(got.Alternatives) != 2 || len(got.Alternatives[0]) != 0 {
		t.Errorf("requirement = %+v, want optional with an anonymous alternative", got)
	}
}

func TestAuthRequirement_Unspecified(t *testing.T) {
	m := mustNormalize(t, doc30(securityPaths))
	got := mustEndpoint(t, m, "GET /orders").AuthRequired
	if got.Status != model.AuthStatusUnspecified || got.Origin != model.AuthOriginUnspecified || got.Alternatives != nil {
		t.Errorf("requirement = %+v, want unspecified", got)
	}
}

func TestAuthRequirement_Scopes(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /orders: {get: {security: [{oauth: ['orders:read'], apiKey: []}], responses: {'200': {description: ok}}}}
components:
  securitySchemes:
    oauth: {type: oauth2, flows: {implicit: {authorizationUrl: 'https://a.example.com', scopes: {'orders:read': r}}}}
    apiKey: {type: apiKey, in: query, name: key}
`))
	got := mustEndpoint(t, m, "GET /orders").AuthRequired
	want := [][]model.SchemeRequirement{{{Scheme: "apiKey"}, {Scheme: "oauth", Scopes: []string{"orders:read"}}}}
	if !equalJSON(t, got.Alternatives, want) {
		t.Errorf("alternatives = %+v, want %+v", got.Alternatives, want)
	}
	if !slices.Equal(got.Scopes(), []string{"orders:read"}) || !slices.Equal(got.Schemes(), []string{"apiKey", "oauth"}) {
		t.Errorf("flattened = %v %v", got.Schemes(), got.Scopes())
	}
}

func TestAuthRequirement_UndefinedScheme(t *testing.T) {
	m := mustNormalize(t, doc30(`security: [{rootMissing: []}]
paths:
  /a: {get: {security: [{sessionCookie: []}], responses: {'200': {description: ok}}}}
  /b: {get: {responses: {'200': {description: ok}}}}
  /c: {get: {responses: {'200': {description: ok}}}}
`))
	if got := mustEndpoint(t, m, "GET /a").AuthRequired; got.Status != model.AuthStatusRequired || got.Alternatives[0][0].Scheme != "sessionCookie" {
		t.Errorf("requirement = %+v, want the undefined scheme kept", got)
	}
	mustWarn(t, m, WarnSecuritySchemeUndefined, "#/paths/~1a/get/security/0")
	// The root requirement is reported once, not per endpoint.
	if ws := warningsWith(m, WarnSecuritySchemeUndefined, "#/security"); len(ws) != 1 || ws[0].Location != "#/security/0" {
		t.Errorf("root warnings = %+v", ws)
	}
}

func TestAuthRequirement_InvalidStructure(t *testing.T) {
	e := mustFail(t, nil, doc30("paths:\n  /a: {get: {security: {bearer: []}, responses: {'200': {description: ok}}}}\n"), CodeInvalidStructure)
	if e.Location != "#/paths/~1a/get/security" {
		t.Errorf("location = %q", e.Location)
	}
}
