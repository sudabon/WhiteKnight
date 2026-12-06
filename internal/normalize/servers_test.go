package normalize

import (
	"testing"

	"github.com/sudabon/whiteknight/internal/model"
)

func TestServers_VariableDefaults(t *testing.T) {
	m := mustNormalize(t, doc30(`servers:
  - url: 'https://{env}.example.com/v1'
    variables:
      env: {default: api, enum: [api, staging]}
      unused: {default: x}
paths:
  /orders: {get: {responses: {'200': {description: ok}}}}
`))
	if len(m.Servers) != 1 {
		t.Fatalf("Servers = %+v", m.Servers)
	}
	s := m.Servers[0]
	want := model.Server{
		URL: "https://{env}.example.com/v1", ResolvedURL: "https://api.example.com/v1", Host: "api.example.com", BasePath: "/v1",
		Variables: []model.ServerVariable{{Name: "env", Default: "api", Enum: []string{"api", "staging"}}, {Name: "unused", Default: "x"}},
		Level:     model.ServerLevelRoot,
	}
	if !equalJSON(t, s, want) {
		t.Errorf("server = %+v, want %+v", s, want)
	}
	if eps := mustEndpoint(t, m, "GET /orders").Servers; len(eps) != 1 || eps[0].ResolvedURL != "https://api.example.com/v1" {
		t.Errorf("effective servers = %+v", eps)
	}
}

func TestServers_OperationLevelWins(t *testing.T) {
	m := mustNormalize(t, doc30(`servers: [{url: 'https://a.example.com'}]
paths:
  /orders:
    get: {responses: {'200': {description: ok}}}
  /reports:
    get:
      servers: [{url: 'https://b.example.com/reports/'}]
      responses: {'200': {description: ok}}
    post: {responses: {'200': {description: ok}}}
  /files:
    servers: [{url: 'https://c.example.com'}]
    get: {responses: {'200': {description: ok}}}
`))
	for id, want := range map[string]struct{ url, level, basePath string }{
		"GET /orders":   {"https://a.example.com", model.ServerLevelRoot, ""},
		"GET /reports":  {"https://b.example.com/reports/", model.ServerLevelOperation, "/reports"},
		"POST /reports": {"https://a.example.com", model.ServerLevelRoot, ""},
		"GET /files":    {"https://c.example.com", model.ServerLevelPath, ""},
	} {
		got := mustEndpoint(t, m, id).Servers
		if len(got) != 1 || got[0].URL != want.url || got[0].Level != want.level || got[0].BasePath != want.basePath {
			t.Errorf("%s servers = %+v, want %s at %s", id, got, want.url, want.level)
		}
	}
	if len(m.Servers) != 1 || m.Servers[0].URL != "https://a.example.com" {
		t.Errorf("root servers = %+v", m.Servers)
	}
}

func TestServers_RelativeURL(t *testing.T) {
	m := mustNormalize(t, doc30(`servers: [{url: /api}, {url: 'http://user@localhost:8080/base?x=1'}]
paths:
  /orders: {get: {responses: {'200': {description: ok}}}}
`))
	if len(m.Servers) != 2 {
		t.Fatalf("Servers = %+v", m.Servers)
	}
	if s := m.Servers[0]; s.Host != "" || s.BasePath != "/api" || s.ResolvedURL != "/api" {
		t.Errorf("relative server = %+v, want no host and base path /api", s)
	}
	if s := m.Servers[1]; s.Host != "localhost:8080" || s.BasePath != "/base" {
		t.Errorf("absolute server = %+v", s)
	}
}

func TestServers_None(t *testing.T) {
	m := mustNormalize(t, doc30(`servers: []
paths:
  /orders: {get: {servers: [], responses: {'200': {description: ok}}}}
`))
	if len(m.Servers) != 0 || m.Servers == nil {
		t.Errorf("root servers = %#v, want an empty list", m.Servers)
	}
	if s := mustEndpoint(t, m, "GET /orders").Servers; s != nil {
		t.Errorf("effective servers = %+v, want none", s)
	}
}
