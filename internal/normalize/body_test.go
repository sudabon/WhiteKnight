package normalize

import (
	"slices"
	"testing"

	"github.com/sudabon/whiteknight/internal/model"
)

func TestBody_JSONPropertiesExpanded(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /users:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [name]
              properties:
                name: {type: string, example: alice}
                age: {type: integer}
      responses: {'201': {description: created}}
`))
	ep := mustEndpoint(t, m, "POST /users")
	if ep.ReqMediaType != "application/json" || !ep.ReqBodyRequired || ep.ReqSchema == nil {
		t.Errorf("request = %q required=%t schema=%+v", ep.ReqMediaType, ep.ReqBodyRequired, ep.ReqSchema)
	}
	name := mustParam(t, ep, "name", model.ParamInBody)
	if name.Type != model.TypeString || !name.Required || string(name.Example) != `"alice"` || name.ExampleSource != model.ExampleFromSchemaExample {
		t.Errorf("name = %+v", name)
	}
	if age := mustParam(t, ep, "age", model.ParamInBody); age.Type != model.TypeInteger || age.Required {
		t.Errorf("age = %+v", age)
	}
}

func TestBody_ReferencedSchemaAndBody(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /users:
    post:
      requestBody: {$ref: '#/components/requestBodies/NewUser'}
      responses: {'201': {description: created}}
components:
  requestBodies:
    NewUser:
      content:
        application/merge-patch+json: {schema: {$ref: '#/components/schemas/User'}}
        application/vnd.api+json: {schema: {type: string}}
  schemas:
    User:
      type: object
      required: [email]
      properties:
        email: {type: string, format: email}
        role: {$ref: '#/components/schemas/Role'}
    Role: {type: string, enum: [admin, member]}
`))
	ep := mustEndpoint(t, m, "POST /users")
	if ep.ReqMediaType != "application/merge-patch+json" || ep.ReqSchema == nil || ep.ReqSchema.Ref != "User" {
		t.Errorf("request = %q %+v, want the first +json type and a reference to User", ep.ReqMediaType, ep.ReqSchema)
	}
	if p := mustParam(t, ep, "email", model.ParamInBody); !p.Required || p.Format != "email" {
		t.Errorf("email = %+v", p)
	}
	if p := mustParam(t, ep, "role", model.ParamInBody); p.Type != model.TypeString || string(p.Example) != `"admin"` || p.ExampleSource != model.ExampleFromEnum {
		t.Errorf("role = %+v", p)
	}
}

func TestBody_JSONPreferred(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /users:
    post:
      requestBody:
        content:
          application/xml: {schema: {type: object, properties: {x: {type: string}}}}
          multipart/form-data: {schema: {type: object, properties: {file: {type: string}}}}
          application/json: {schema: {type: object, properties: {name: {type: string}}}}
      responses: {'201': {description: created}}
`))
	ep := mustEndpoint(t, m, "POST /users")
	if ep.ReqMediaType != "application/json" {
		t.Errorf("media type = %q", ep.ReqMediaType)
	}
	if len(ep.Params) != 1 || ep.Params[0].Name != "name" {
		t.Errorf("params = %+v", ep.Params)
	}
	// Form types follow JSON types, urlencoded before multipart.
	m = mustNormalize(t, doc30(`paths:
  /upload:
    post:
      requestBody:
        content:
          multipart/form-data: {schema: {type: object, properties: {file: {type: string}}}}
          application/x-www-form-urlencoded: {schema: {type: object, properties: {field: {type: string}}}}
      responses: {'201': {description: created}}
`))
	if ep := mustEndpoint(t, m, "POST /upload"); ep.ReqMediaType != "application/x-www-form-urlencoded" || ep.Params[0].Name != "field" {
		t.Errorf("request = %q %+v", ep.ReqMediaType, ep.Params)
	}
}

func TestBody_UnsupportedMediaType(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /files:
    put:
      requestBody:
        content:
          application/octet-stream: {schema: {type: string, format: binary}}
      responses: {'204': {description: stored}}
`))
	ep := mustEndpoint(t, m, "PUT /files")
	if ep.ReqMediaType != "application/octet-stream" || ep.ReqSchema == nil || ep.ReqSchema.Format != "binary" {
		t.Errorf("request = %q %+v", ep.ReqMediaType, ep.ReqSchema)
	}
	for _, p := range ep.Params {
		if p.In == model.ParamInBody {
			t.Errorf("unexpected body parameter %+v", p)
		}
	}
	mustWarn(t, m, WarnUnsupportedMediaType, "#/paths/~1files/put/requestBody/content")
}

func TestBody_NonObjectNotExpanded(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /tags:
    post:
      requestBody: {content: {application/json: {schema: {type: array, items: {type: string}}}}}
      responses: {'201': {description: created}}
`))
	if ep := mustEndpoint(t, m, "POST /tags"); len(ep.Params) != 0 || ep.ReqSchema.Type != model.TypeArray {
		t.Errorf("request = %+v params %+v", ep.ReqSchema, ep.Params)
	}
}

func TestResponses_SmallestSuccess(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /orders:
    post:
      responses:
        '404': {description: missing}
        '201':
          description: created
          content: {application/json: {schema: {type: string}}}
        '200':
          description: ok
          content:
            application/xml: {schema: {type: boolean}}
            application/json: {schema: {$ref: '#/components/schemas/Order'}}
        default: {description: error}
        x-note: ignored
components:
  schemas:
    Order: {type: object, properties: {id: {type: integer}}}
`))
	ep := mustEndpoint(t, m, "POST /orders")
	if ep.RespStatus != "200" || ep.RespMediaType != "application/json" || ep.RespSchema == nil || ep.RespSchema.Ref != "Order" {
		t.Errorf("primary = %s %s %+v", ep.RespStatus, ep.RespMediaType, ep.RespSchema)
	}
	if want := []string{"200", "201", "404", "default"}; !slices.Equal(ep.ResponseStatuses, want) {
		t.Errorf("statuses = %v, want %v", ep.ResponseStatuses, want)
	}
}

func TestResponses_NoContent(t *testing.T) {
	m := mustNormalize(t, doc30("paths: {'/orders/{id}': {delete: {responses: {'204': {description: gone}}}}}\n"))
	ep := mustEndpoint(t, m, "DELETE /orders/{id}")
	if ep.RespStatus != "204" || ep.RespSchema != nil || ep.RespMediaType != "" {
		t.Errorf("primary = %q %q %+v", ep.RespStatus, ep.RespMediaType, ep.RespSchema)
	}
}

func TestResponses_DefaultOnly(t *testing.T) {
	m := mustNormalize(t, doc30("paths: {/a: {get: {responses: {default: {description: any, content: {application/json: {schema: {type: string}}}}}}}}\n"))
	if ep := mustEndpoint(t, m, "GET /a"); ep.RespStatus != "default" || ep.RespSchema == nil || ep.RespSchema.Type != model.TypeString {
		t.Errorf("primary = %q %+v", ep.RespStatus, ep.RespSchema)
	}
}

func TestResponses_RangeAndNone(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /a: {get: {responses: {'2XX': {description: ok}, '400': {description: bad}, default: {description: e}}}}
  /b: {get: {responses: {'404': {description: missing}}}}
  /c: {get: {responses: {'200': {$ref: '#/components/responses/Ok'}}}}
components:
  responses:
    Ok: {description: ok, content: {application/json: {schema: {type: integer}}}}
`))
	if ep := mustEndpoint(t, m, "GET /a"); ep.RespStatus != "2XX" {
		t.Errorf("GET /a primary = %q, want 2XX", ep.RespStatus)
	}
	if ep := mustEndpoint(t, m, "GET /b"); ep.RespStatus != "" || ep.RespSchema != nil || !slices.Equal(ep.ResponseStatuses, []string{"404"}) {
		t.Errorf("GET /b primary = %q %+v statuses %v", ep.RespStatus, ep.RespSchema, ep.ResponseStatuses)
	}
	if ep := mustEndpoint(t, m, "GET /c"); ep.RespStatus != "200" || ep.RespSchema == nil || ep.RespSchema.Type != model.TypeInteger {
		t.Errorf("GET /c primary = %q %+v", ep.RespStatus, ep.RespSchema)
	}
}
