package normalize

import (
	"slices"
	"testing"

	"github.com/sudabon/whiteknight/internal/model"
)

func TestNaming_KindName(t *testing.T) {
	for in, want := range map[string]string{
		"orders":       "order",
		"order-items":  "order_item",
		"order_items":  "order_item",
		"categories":   "category",
		"addresses":    "address",
		"statuses":     "status",
		"people":       "person",
		"children":     "child",
		"data":         "data",
		"OrderItem":    "order_item",
		"OrderItems":   "order_item",
		"orderItems":   "order_item",
		"HTTPServers":  "http_server",
		"boxes":        "box",
		"matches":      "match",
		"wishes":       "wish",
		"class":        "class",
		"user":         "user",
		"v2Users":      "v2_user",
		"buses":        "bus",
		"user.profile": "user_profile",
		"":             "",
		"--":           "",
	} {
		if got := kindName(in); got != want {
			t.Errorf("kindName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestObjects_PathAndResponseSchema(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /orders/{id}:
    get:
      responses:
        '200':
          description: ok
          content: {application/json: {schema: {$ref: '#/components/schemas/Order'}}}
components:
  schemas:
    Order:
      type: object
      properties:
        id: {type: integer}
        user_id: {type: integer}
        total: {type: number}
`))
	o := mustObject(t, m, "order")
	if o.IDField != "id" || !slices.Equal(o.OwnerFields, []string{"user_id"}) || o.Confidence != model.ConfidenceHigh || o.Origin != "heuristic" {
		t.Errorf("order = %+v", o)
	}
	if want := []model.EndpointParamRef{{EndpointID: "GET /orders/{id}", Param: "id"}}; !equalJSON(t, o.IDParams, want) {
		t.Errorf("IDParams = %+v, want %+v", o.IDParams, want)
	}
	if !slices.Equal(o.SchemaKeys, []string{"Order"}) {
		t.Errorf("SchemaKeys = %v", o.SchemaKeys)
	}
	rules := map[string]bool{}
	for _, e := range o.Evidence {
		rules[e.Rule] = true
		if e.Location == "" {
			t.Errorf("evidence %+v has no location", e)
		}
	}
	for _, rule := range []string{"path_segment", "response_schema", "component_name", "owner_field"} {
		if !rules[rule] {
			t.Errorf("evidence %+v lacks %s", o.Evidence, rule)
		}
	}
	if len(m.Objects) != 1 {
		t.Errorf("objects = %+v, want only order", m.Objects)
	}
}

func TestObjects_NestedParentScope(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /users/{userId}/orders/{orderId}:
    get: {responses: {'200': {description: ok}}}
`))
	user, order := mustObject(t, m, "user"), mustObject(t, m, "order")
	if user.Confidence != model.ConfidenceMedium || order.Confidence != model.ConfidenceMedium {
		t.Errorf("confidences = %s %s, want medium", user.Confidence, order.Confidence)
	}
	const id = "GET /users/{userId}/orders/{orderId}"
	if !equalJSON(t, user.IDParams, []model.EndpointParamRef{{EndpointID: id, Param: "userId"}}) ||
		!equalJSON(t, order.IDParams, []model.EndpointParamRef{{EndpointID: id, Param: "orderId"}}) {
		t.Errorf("IDParams = %+v / %+v", user.IDParams, order.IDParams)
	}
	if want := []model.ParentScope{{Kind: "user", Param: "userId"}}; !equalJSON(t, order.ParentScopes, want) {
		t.Errorf("order parents = %+v, want %+v", order.ParentScopes, want)
	}
	if user.ParentScopes != nil {
		t.Errorf("user parents = %+v", user.ParentScopes)
	}
}

func TestObjects_TenantField(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /projects/{projectId}:
    get:
      responses:
        '200':
          description: ok
          content: {application/json: {schema: {$ref: '#/components/schemas/ProjectView'}}}
components:
  schemas:
    ProjectView:
      type: object
      properties:
        projectId: {type: string}
        tenant_id: {type: string}
        Owner-Id: {type: string}
        members: {type: array, items: {type: string}}
`))
	o := mustObject(t, m, "project")
	if !slices.Equal(o.TenantFields, []string{"tenant_id"}) || !slices.Equal(o.OwnerFields, []string{"Owner-Id"}) || o.IDField != "projectId" {
		t.Errorf("project = %+v", o)
	}
	if o.Confidence != model.ConfidenceHigh {
		t.Errorf("confidence = %s, want high from the response schema", o.Confidence)
	}
}

func TestObjects_KindNames(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /order-items/{itemId}: {get: {responses: {'200': {description: ok}}}}
  /categories/{id}: {get: {responses: {'200': {description: ok}}}}
  /api/v1/invoices/{invoice_id}: {get: {responses: {'200': {description: ok}}}}
`))
	var kinds []string
	for _, o := range m.Objects {
		kinds = append(kinds, o.Kind)
	}
	if want := []string{"category", "invoice", "order_item"}; !slices.Equal(kinds, want) {
		t.Errorf("kinds = %v, want %v", kinds, want)
	}
}

func TestObjects_NonIDParameterIgnored(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /reports/{year}: {get: {responses: {'200': {description: ok}}}}
  /v1/{id}: {get: {responses: {'200': {description: ok}}}}
  /api/{id}: {get: {responses: {'200': {description: ok}}}}
  /payments/{paid}: {get: {responses: {'200': {description: ok}}}}
`))
	if len(m.Objects) != 0 || m.Objects == nil {
		t.Errorf("objects = %#v, want an empty list", m.Objects)
	}
}

func TestObjects_UUIDFormat(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /sessions/{token}:
    get:
      parameters: [{name: token, in: path, required: true, schema: {type: string, format: uuid}}]
      responses: {'200': {description: ok}}
`))
	if o := mustObject(t, m, "session"); o.IDParams[0].Param != "token" {
		t.Errorf("session = %+v", o)
	}
}

func TestObjects_SchemaOnlyIsLow(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /search: {get: {responses: {'200': {description: ok}}}}
components:
  schemas:
    Invoice:
      type: object
      properties:
        invoiceId: {type: string}
        customer_id: {type: string}
        org_id: {type: string}
    Error:
      type: object
      properties: {message: {type: string}}
`))
	o := mustObject(t, m, "invoice")
	if o.Confidence != model.ConfidenceLow || o.IDField != "invoiceId" || len(o.IDParams) != 0 ||
		!slices.Equal(o.OwnerFields, []string{"customer_id"}) || !slices.Equal(o.TenantFields, []string{"org_id"}) {
		t.Errorf("invoice = %+v", o)
	}
	if len(m.Objects) != 1 {
		t.Errorf("objects = %+v, want only invoice (Error has no ID field)", m.Objects)
	}
}

func TestObjects_MergedKinds(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /orders/{id}: {get: {responses: {'200': {description: ok}}}, delete: {responses: {'204': {description: gone}}}}
  /users/{userId}/orders/{orderId}: {get: {responses: {'200': {description: ok}}}}
components:
  schemas:
    Order: {type: object, properties: {id: {type: string, format: uuid}, ownerId: {type: string}}}
`))
	o := mustObject(t, m, "order")
	want := []model.EndpointParamRef{
		{EndpointID: "GET /orders/{id}", Param: "id"},
		{EndpointID: "DELETE /orders/{id}", Param: "id"},
		{EndpointID: "GET /users/{userId}/orders/{orderId}", Param: "orderId"},
	}
	if !equalJSON(t, o.IDParams, want) {
		t.Errorf("IDParams = %+v, want %+v", o.IDParams, want)
	}
	if o.Confidence != model.ConfidenceHigh || !slices.Equal(o.OwnerFields, []string{"ownerId"}) {
		t.Errorf("order = %+v, want high from the component name", o)
	}
}
