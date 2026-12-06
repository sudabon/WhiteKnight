package normalize

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sudabon/whiteknight/internal/model"
)

// countingServer is a local HTTP server that counts connections and requests.
type countingServer struct {
	*httptest.Server
	conns, requests atomic.Int64
}

func newCountingServer(t *testing.T) *countingServer {
	t.Helper()
	s := &countingServer{}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.requests.Add(1)
		_, _ = w.Write([]byte("type: object\nproperties: {leaked: {type: string}}\n"))
	}))
	s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			s.conns.Add(1)
		}
	}
	s.Start()
	t.Cleanup(s.Close)
	return s
}

func (s *countingServer) assertUntouched(t *testing.T) {
	t.Helper()
	if c, r := s.conns.Load(), s.requests.Load(); c != 0 || r != 0 {
		t.Errorf("the local server saw %d connections and %d requests, want none", c, r)
	}
}

func TestRef_ComponentParameter(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /orders/{id}:
    get:
      parameters:
        - $ref: '#/components/parameters/OrderId'
      responses: {'200': {description: ok}}
components:
  parameters:
    OrderId: {name: id, in: path, required: true, schema: {type: integer}}
`))
	p := mustParam(t, mustEndpoint(t, m, "GET /orders/{id}"), "id", model.ParamInPath)
	if p.Type != model.TypeInteger || !p.Required {
		t.Errorf("param = %+v, want a required integer", p)
	}
	if ws := documentWarnings(m); len(ws) != 0 {
		t.Errorf("warnings = %+v", ws)
	}
}

func TestRef_PointerEscapes(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /orders/{id}:
    parameters:
      - {name: id, in: path, required: true, schema: {type: integer}}
    get:
      responses:
        '200':
          description: ok
          content:
            application/json:
              schema: {$ref: '#/components/schemas/a~1b~0c'}
  /copy/{id}:
    get:
      parameters:
        - $ref: '#/paths/~1orders~1%7Bid%7D/parameters/0'
      responses: {'200': {description: ok}}
components:
  schemas:
    a/b~c: {type: object, properties: {id: {type: integer}}}
`))
	ep := mustEndpoint(t, m, "GET /orders/{id}")
	if ep.RespSchema == nil || ep.RespSchema.Ref != "a/b~c" || m.ResolveSchema(ep.RespSchema) == nil {
		t.Errorf("RespSchema = %+v, want a reference to a/b~c", ep.RespSchema)
	}
	if p := mustParam(t, mustEndpoint(t, m, "GET /copy/{id}"), "id", model.ParamInPath); p.Type != model.TypeInteger {
		t.Errorf("percent-encoded reference resolved to %+v", p)
	}
}

func TestRef_Unresolved(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /orders:
    get:
      parameters:
        - $ref: '#/components/parameters/A'
        - {name: limit, in: query, schema: {type: integer}}
      responses:
        '200':
          description: ok
          content:
            application/json:
              schema: {$ref: '#/components/schemas/Order'}
components:
  parameters:
    A: {$ref: '#/components/parameters/B'}
    B: {$ref: '#/components/parameters/A'}
  schemas:
    Order:
      type: object
      properties:
        id: {type: integer}
        customer: {$ref: '#/components/schemas/Missing'}
    Loop1: {$ref: '#/components/schemas/Loop2'}
    Loop2: {$ref: '#/components/schemas/Loop1'}
`))
	ep := mustEndpoint(t, m, "GET /orders")
	if len(ep.Params) != 1 || ep.Params[0].Name != "limit" {
		t.Errorf("params = %+v, want only limit (the circular parameter is excluded)", ep.Params)
	}
	mustWarn(t, m, WarnRefUnresolved, "#/paths/~1orders/get/parameters/0")
	w := mustWarn(t, m, WarnRefUnresolved, "#/components/schemas/Order/properties/customer")
	if !strings.Contains(w.Message, "#/components/schemas/Missing") {
		t.Errorf("message = %q, want the reference value", w.Message)
	}
	order := m.Schemas["Order"]
	if order == nil || len(order.Properties) != 2 {
		t.Fatalf("Order = %+v", order)
	}
	customer := order.Properties[0].Schema
	if !customer.Unresolved || customer.UnresolvedRef != "#/components/schemas/Missing" || customer.Type != model.TypeUnknown {
		t.Errorf("customer = %+v, want an unresolved schema", customer)
	}
	for _, key := range []string{"Loop1", "Loop2"} {
		if s := m.Schemas[key]; s == nil || !s.Unresolved {
			t.Errorf("Schemas[%s] = %+v, want an unresolved schema", key, s)
		}
		mustWarn(t, m, WarnRefUnresolved, "#/components/schemas/"+key)
	}
	assertRefsResolve(t, m)
}

func TestRef_ChainLimit(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(doc30("paths:\n  /a:\n    get:\n      parameters: [{$ref: '#/components/parameters/P0'}]\n      responses: {'200': {description: ok}}\ncomponents:\n  parameters:\n"))
	for i := range 40 {
		sb.WriteString("    P" + strconv.Itoa(i) + ": {$ref: '#/components/parameters/P" + strconv.Itoa(i+1) + "'}\n")
	}
	sb.WriteString("    P40: {name: q, in: query}\n")
	m := mustNormalize(t, sb.String())
	if len(mustEndpoint(t, m, "GET /a").Params) != 0 {
		t.Error("a parameter behind a too long chain must be excluded")
	}
	w := mustWarn(t, m, WarnRefUnresolved, "#/paths/~1a/get/parameters/0")
	if !strings.Contains(w.Message, "chain limit") {
		t.Errorf("message = %q", w.Message)
	}
	// Within the limit the chain resolves.
	m, err := (&Normalizer{Limits: Limits{MaxRefChain: 64}}).Normalize(t.Context(), testProjectID, []byte(sb.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(mustEndpoint(t, m, "GET /a").Params) != 1 {
		t.Error("the chain within the limit must resolve")
	}
}

func TestRef_URLNotFetched(t *testing.T) {
	srv := newCountingServer(t)
	ref := srv.URL + "/schema.yaml"
	m := mustNormalize(t, doc31(`paths:
  /orders:
    get:
      parameters:
        - $ref: '`+srv.URL+`/parameters.yaml#/Limit'
      responses:
        '200':
          description: ok
          content:
            application/json:
              schema: {$ref: '`+ref+`'}
`))
	srv.assertUntouched(t)
	ep := mustEndpoint(t, m, "GET /orders")
	if ep.RespSchema == nil || !ep.RespSchema.Unresolved || ep.RespSchema.UnresolvedRef != ref {
		t.Errorf("RespSchema = %+v, want an unresolved schema", ep.RespSchema)
	}
	w := mustWarn(t, m, WarnExternalRefUnresolved, "#/paths/~1orders/get/responses/200/content/application~1json/schema")
	if !strings.Contains(w.Message, ref) {
		t.Errorf("message = %q, want the reference value", w.Message)
	}
	if len(ep.Params) != 0 {
		t.Errorf("params = %+v, want the external parameter excluded", ep.Params)
	}
	mustWarn(t, m, WarnExternalRefUnresolved, "#/paths/~1orders/get/parameters/0")
}

func TestRef_RelativeFileNotRead(t *testing.T) {
	dir := t.TempDir()
	const marker = "COMMON_YAML_MUST_NOT_BE_READ"
	common := "components:\n  schemas:\n    User:\n      type: object\n      properties:\n        " + marker + ": {type: string}\n"
	if err := os.WriteFile(filepath.Join(dir, "common.yaml"), []byte(common), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	for _, ref := range []string{"./common.yaml#/components/schemas/User", "common.yaml", "file://" + filepath.Join(dir, "common.yaml"), filepath.Join(dir, "common.yaml")} {
		m := mustNormalize(t, doc30(`paths:
  /users:
    get:
      responses:
        '200':
          description: ok
          content:
            application/json:
              schema: {$ref: '`+ref+`'}
`))
		data, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), marker) {
			t.Errorf("%s: the model contains the content of common.yaml", ref)
		}
		if countWarnings(m, WarnExternalRefUnresolved) != 1 {
			t.Errorf("%s: warnings = %+v", ref, m.Warnings)
		}
	}
}

func TestRef_ExternalPathItem(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /orders: {$ref: 'paths/orders.yaml'}
  /users:
    get:
      responses: {'200': {description: ok}}
`))
	if ids := endpointIDs(m); len(ids) != 1 || ids[0] != "GET /users" {
		t.Errorf("endpoints = %v, want only GET /users", ids)
	}
	mustWarn(t, m, WarnExternalRefUnresolved, "#/paths/~1orders")
}

func TestRef_ExternalElements(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /orders:
    post:
      requestBody: {$ref: 'bodies.yaml#/Order'}
      responses:
        '201': {$ref: 'responses.yaml#/Created'}
        '400': {description: bad}
components:
  securitySchemes:
    remote: {$ref: 'https://example.com/schemes.yaml#/bearer'}
`))
	ep := mustEndpoint(t, m, "POST /orders")
	if ep.ReqMediaType != "" || ep.ReqSchema != nil {
		t.Errorf("request body = %q %+v, want it excluded", ep.ReqMediaType, ep.ReqSchema)
	}
	if len(ep.ResponseStatuses) != 1 || ep.ResponseStatuses[0] != "400" || ep.RespStatus != "" {
		t.Errorf("responses = %v primary %q, want only 400 and no primary", ep.ResponseStatuses, ep.RespStatus)
	}
	if len(m.AuthSchemes) != 0 {
		t.Errorf("AuthSchemes = %+v, want the external scheme excluded", m.AuthSchemes)
	}
	if n := countWarnings(m, WarnExternalRefUnresolved); n != 3 {
		t.Errorf("%d external_ref_unresolved warnings, want 3: %+v", n, m.Warnings)
	}
}

// assertRefsResolve checks that every Ref in the model names a Schemas key.
func assertRefsResolve(t *testing.T, m *model.CanonicalModel) {
	t.Helper()
	var visit func(where string, s *model.Schema)
	visit = func(where string, s *model.Schema) {
		if s == nil {
			return
		}
		if s.Ref != "" {
			if _, ok := m.Schemas[s.Ref]; !ok {
				t.Errorf("%s: reference %q has no schema", where, s.Ref)
			}
			return
		}
		for _, p := range s.Properties {
			visit(where+"."+p.Name, p.Schema)
		}
		visit(where+"[]", s.Items)
		for _, c := range append(append([]*model.Schema{}, s.OneOf...), s.AnyOf...) {
			visit(where+"|", c)
		}
	}
	for key, s := range m.Schemas {
		visit(key, s)
	}
	for _, ep := range m.Endpoints {
		visit(ep.ID+" request", ep.ReqSchema)
		visit(ep.ID+" response", ep.RespSchema)
		for _, p := range ep.Params {
			visit(ep.ID+" "+p.Name, p.Schema)
		}
	}
}
