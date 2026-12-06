package normalize

import (
	"slices"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/model"
)

func TestEndpoints_IDAndOrder(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /orders/{id}:
    delete: {responses: {'204': {description: gone}}}
    get:
      operationId: getOrder
      summary: Get an order
      description: Returns one order.
      tags: [orders, read]
      deprecated: true
      responses: {'200': {description: ok}}
  /orders:
    trace: {responses: {'200': {description: ok}}}
    options: {responses: {'200': {description: ok}}}
    patch: {responses: {'200': {description: ok}}}
    put: {responses: {'200': {description: ok}}}
    post: {responses: {'200': {description: ok}}}
    head: {responses: {'200': {description: ok}}}
    get: {responses: {'200': {description: ok}}}
    x-internal: true
  x-extension: {}
`))
	want := []string{
		"GET /orders", "HEAD /orders", "POST /orders", "PUT /orders", "PATCH /orders", "OPTIONS /orders", "TRACE /orders",
		"GET /orders/{id}", "DELETE /orders/{id}",
	}
	if got := endpointIDs(m); !slices.Equal(got, want) {
		t.Errorf("endpoints = %v, want %v", got, want)
	}
	ep := mustEndpoint(t, m, "GET /orders/{id}")
	if ep.Method != "GET" || ep.PathTemplate != "/orders/{id}" || ep.OperationID != "getOrder" || ep.Summary != "Get an order" ||
		ep.Description != "Returns one order." || !slices.Equal(ep.Tags, []string{"orders", "read"}) || !ep.Deprecated {
		t.Errorf("endpoint = %+v", ep)
	}
	if ep.Handler != nil {
		t.Error("Handler must be unset")
	}
}

func TestEndpoints_DuplicateTemplate(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /orders/{orderId}:
    get: {responses: {'200': {description: ok}}}
  /orders/{id}:
    get: {responses: {'200': {description: ok}}}
`))
	if got := endpointIDs(m); !slices.Equal(got, []string{"GET /orders/{id}"}) {
		t.Errorf("endpoints = %v", got)
	}
	w := mustWarn(t, m, WarnDuplicatePathTemplate, "#/paths/~1orders~1{orderId}")
	if !strings.Contains(w.Message, "/orders/{orderId}") {
		t.Errorf("message = %q", w.Message)
	}
}

func TestEndpoints_WebhooksAndCallbacks(t *testing.T) {
	m := mustNormalize(t, doc31(`paths:
  /orders:
    post:
      callbacks:
        onShipped:
          '{$request.body#/url}': {post: {responses: {'200': {description: ok}}}}
      responses: {'200': {description: ok}}
webhooks:
  orderCreated: {post: {responses: {'200': {description: ok}}}}
`))
	if got := endpointIDs(m); !slices.Equal(got, []string{"POST /orders"}) {
		t.Errorf("endpoints = %v, want only POST /orders", got)
	}
}

func TestEndpoints_Limit(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("paths:\n")
	for _, p := range []string{"/a", "/b", "/c"} {
		sb.WriteString("  " + p + ": {get: {responses: {'200': {description: ok}}}, post: {responses: {'200': {description: ok}}}}\n")
	}
	n := &Normalizer{Limits: Limits{MaxEndpoints: 5}}
	e := mustFail(t, n, doc30(sb.String()), CodeLimitExceeded)
	if !strings.Contains(e.Message, "5 endpoints") {
		t.Errorf("message = %q", e.Message)
	}
	n.Limits.MaxEndpoints = 6
	if _, err := n.Normalize(t.Context(), testProjectID, []byte(doc30(sb.String()))); err != nil {
		t.Errorf("6 endpoints within the limit: %v", err)
	}
}

func TestStructure_ParameterWithoutIn(t *testing.T) {
	e := mustFail(t, nil, doc30(`paths:
  /orders/{id}:
    get:
      parameters:
        - {name: id, schema: {type: integer}}
      responses: {'200': {description: ok}}
`), CodeInvalidStructure)
	if e.Location != "#/paths/~1orders~1{id}/get/parameters/0" {
		t.Errorf("location = %q", e.Location)
	}
	if s := e.Error(); !strings.HasPrefix(s, "openapi_invalid_structure: ") || !strings.HasSuffix(s, "(at #/paths/~1orders~1{id}/get/parameters/0)") {
		t.Errorf("Error() = %q", s)
	}
}

func TestStructure_Invalid(t *testing.T) {
	for _, tc := range []struct{ name, doc, location string }{
		{"paths not a mapping", doc30("paths: [a]\n"), "#/paths"},
		{"path without slash", doc30("paths: {orders: {get: {responses: {}}}}\n"), "#/paths/orders"},
		{"path item not a mapping", doc30("paths: {/a: [get]}\n"), "#/paths/~1a"},
		{"operation not a mapping", doc30("paths: {/a: {get: yes}}\n"), "#/paths/~1a/get"},
		{"components not a mapping", doc30("paths: {/a: {get: {}}}\ncomponents: [x]\n"), "#/components"},
		{"parameters not a list", doc30("paths: {/a: {get: {parameters: {a: b}}}}\n"), "#/paths/~1a/get/parameters"},
		{"parameter not a mapping", doc30("paths: {/a: {get: {parameters: [q]}}}\n"), "#/paths/~1a/get/parameters/0"},
		{"parameter without name", doc30("paths: {/a: {get: {parameters: [{in: query}]}}}\n"), "#/paths/~1a/get/parameters/0"},
		{"parameter with bad in", doc30("paths: {/a: {get: {parameters: [{name: q, in: body}]}}}\n"), "#/paths/~1a/get/parameters/0"},
		{"referenced parameter", doc30("paths: {/a: {get: {parameters: [{$ref: '#/components/parameters/P'}]}}}\ncomponents: {parameters: {P: {name: q}}}\n"), "#/components/parameters/P"},
		{"root not a mapping", "[openapi]\n", "#"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if e := mustFail(t, nil, tc.doc, CodeInvalidStructure); e.Location != tc.location {
				t.Errorf("location = %q, want %q", e.Location, tc.location)
			}
		})
	}
}

func TestStructure_NullFieldsAreAbsent(t *testing.T) {
	m := mustNormalize(t, doc30(`security:
components:
paths:
  /a:
    parameters:
    get:
      security:
      parameters:
      responses: {'200': {description: ok}}
`))
	if ep := mustEndpoint(t, m, "GET /a"); ep.AuthRequired.Status != model.AuthStatusUnspecified || len(ep.Params) != 0 {
		t.Errorf("endpoint = %+v", ep)
	}
	mustFail(t, nil, doc30("paths:\n"), CodeNoEndpoints)
}

func TestStructure_NoEndpoints(t *testing.T) {
	for name, doc := range map[string]string{
		"empty paths 3.0":   doc30("paths: {}\n"),
		"missing paths 3.1": doc31("webhooks:\n  orderCreated: {post: {responses: {'200': {description: ok}}}}\n"),
		"no operations":     doc30("paths: {/a: {parameters: []}}\n"),
		"only external":     doc30("paths: {/a: {$ref: 'other.yaml'}}\n"),
	} {
		t.Run(name, func(t *testing.T) {
			mustFail(t, nil, doc, CodeNoEndpoints)
		})
	}
}

func TestEndpoints_HandlerAndDataFlowsUnset(t *testing.T) {
	m := mustNormalize(t, doc30("paths: {/a: {get: {responses: {'200': {description: ok}}}}}\n"))
	if m.DataFlows == nil || len(m.DataFlows) != 0 {
		t.Errorf("DataFlows = %#v, want empty", m.DataFlows)
	}
	for _, ep := range m.Endpoints {
		if ep.Handler != nil {
			t.Errorf("%s Handler = %+v", ep.ID, ep.Handler)
		}
	}
	if m.Endpoints[0].AuthInferred != nil || m.Endpoints[0].AuthRequired.Status != model.AuthStatusUnspecified {
		t.Errorf("auth = %+v %+v", m.Endpoints[0].AuthRequired, m.Endpoints[0].AuthInferred)
	}
}
