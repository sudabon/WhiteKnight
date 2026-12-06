package normalize

import (
	"testing"

	"github.com/sudabon/whiteknight/internal/model"
)

func TestParams_OperationOverridesPathItem(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /orders/{id}:
    parameters:
      - {name: id, in: path, required: true, schema: {type: string}}
    get:
      parameters:
        - {name: limit, in: query, schema: {type: integer}}
        - {name: id, in: path, required: true, schema: {type: integer}}
      responses: {'200': {description: ok}}
`))
	ep := mustEndpoint(t, m, "GET /orders/{id}")
	want := []model.Param{
		{Name: "id", In: "path", Type: "integer", Required: true, Style: "simple", Explode: false, Schema: &model.Schema{Type: "integer"}},
		{Name: "limit", In: "query", Type: "integer", Required: false, Style: "form", Explode: true, Schema: &model.Schema{Type: "integer"}},
	}
	if !equalJSON(t, ep.Params, want) {
		t.Errorf("params = %+v, want %+v", ep.Params, want)
	}
}

func TestParams_UndeclaredTemplateVariable(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /users/{userId}/orders/{orderId}:
    get:
      parameters:
        - {name: orderId, in: path, required: true, schema: {type: integer}}
      responses: {'200': {description: ok}}
`))
	ep := mustEndpoint(t, m, "GET /users/{userId}/orders/{orderId}")
	p := mustParam(t, ep, "userId", model.ParamInPath)
	if p.Type != model.TypeString || !p.Required {
		t.Errorf("userId = %+v, want a required string", p)
	}
	if ep.Params[0].Name != "userId" || ep.Params[1].Name != "orderId" {
		t.Errorf("params = %+v, want template order", ep.Params)
	}
	w := mustWarn(t, m, WarnPathParamUndeclared, "#/paths/~1users~1{userId}~1orders~1{orderId}/get")
	if w.Message == "" {
		t.Error("empty message")
	}
}

func TestParams_ReservedHeadersIgnored(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /orders:
    get:
      parameters:
        - {name: Authorization, in: header, schema: {type: string}}
        - {name: accept, in: header, schema: {type: string}}
        - {name: CONTENT-TYPE, in: header, schema: {type: string}}
        - {name: X-Request-Id, in: header, schema: {type: string}}
        - {name: session, in: cookie, schema: {type: string}}
        - {name: Authorization, in: query, schema: {type: string}}
      responses: {'200': {description: ok}}
`))
	ep := mustEndpoint(t, m, "GET /orders")
	var got []string
	for _, p := range ep.Params {
		got = append(got, p.In+":"+p.Name)
	}
	want := []string{"query:Authorization", "header:X-Request-Id", "cookie:session"}
	if !equalJSON(t, got, want) {
		t.Errorf("params = %v, want %v", got, want)
	}
	if p := mustParam(t, ep, "session", model.ParamInCookie); p.Style != "form" || !p.Explode {
		t.Errorf("cookie defaults = %+v", p)
	}
	if p := mustParam(t, ep, "X-Request-Id", model.ParamInHeader); p.Style != "simple" || p.Explode {
		t.Errorf("header defaults = %+v", p)
	}
}

func TestParams_EnumExample(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /orders:
    get:
      parameters:
        - {name: status, in: query, schema: {type: string, enum: [open, closed]}}
      responses: {'200': {description: ok}}
`))
	p := mustParam(t, mustEndpoint(t, m, "GET /orders"), "status", model.ParamInQuery)
	if string(p.Example) != `"open"` || p.ExampleSource != model.ExampleFromEnum {
		t.Errorf("example = %s from %q, want \"open\" from enum", p.Example, p.ExampleSource)
	}
}

func TestParams_ExamplePriority(t *testing.T) {
	for _, tc := range []struct {
		name, param, source, want string
	}{
		{"parameter example", `{name: q, in: query, example: 1, examples: {a: {value: 2}}, schema: {type: integer, example: 3, default: 4, enum: [5]}}`, "example", "1"},
		{"examples by key order", `{name: q, in: query, examples: {zeta: {value: 9}, alpha: {value: 2}}, schema: {type: integer, example: 3}}`, "examples", "2"},
		{"examples skip external values", `{name: q, in: query, examples: {a: {externalValue: 'https://x'}, b: {value: 7}}}`, "examples", "7"},
		{"referenced example", `{name: q, in: query, examples: {a: {$ref: '#/components/examples/E'}}}`, "examples", `"from-component"`},
		{"schema example", `{name: q, in: query, schema: {type: integer, example: 3, default: 4, enum: [5]}}`, "schema_example", "3"},
		{"schema examples list", `{name: q, in: query, schema: {type: integer, examples: [6, 7], default: 4}}`, "schema_example", "6"},
		{"default", `{name: q, in: query, schema: {type: integer, default: 4, enum: [5]}}`, "default", "4"},
		{"enum", `{name: q, in: query, schema: {type: integer, enum: [5, 6]}}`, "enum", "5"},
		{"referenced schema", `{name: q, in: query, schema: {$ref: '#/components/schemas/Q'}}`, "default", `"fromref"`},
		{"null example skipped", `{name: q, in: query, example: null, schema: {type: integer, default: 4}}`, "default", "4"},
		{"object example", `{name: q, in: query, example: {b: [1, true], a: x}}`, "example", `{"a":"x","b":[1,true]}`},
		{"none", `{name: q, in: query, schema: {type: integer}}`, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := mustNormalize(t, doc30(`paths:
  /a:
    get:
      parameters: [`+tc.param+`]
      responses: {'200': {description: ok}}
components:
  examples:
    E: {value: from-component}
  schemas:
    Q: {type: string, default: fromref}
`))
			p := mustParam(t, mustEndpoint(t, m, "GET /a"), "q", model.ParamInQuery)
			if string(p.Example) != tc.want || p.ExampleSource != tc.source {
				t.Errorf("example = %s from %q, want %s from %q", p.Example, p.ExampleSource, tc.want, tc.source)
			}
		})
	}
}

func TestParams_ContentSchemaAndStyle(t *testing.T) {
	m := mustNormalize(t, doc30(`paths:
  /a:
    get:
      parameters:
        - {name: filter, in: query, content: {application/json: {schema: {type: object, properties: {x: {type: string}}}}}}
        - {name: ids, in: query, style: spaceDelimited, schema: {type: array, items: {type: integer}}}
        - {name: deep, in: query, style: deepObject, explode: true, schema: {type: object}}
        - {name: id, in: query, required: true, schema: {type: string, format: uuid, nullable: true}}
      responses: {'200': {description: ok}}
`))
	ep := mustEndpoint(t, m, "GET /a")
	if p := mustParam(t, ep, "filter", model.ParamInQuery); p.Type != model.TypeObject || p.Schema == nil {
		t.Errorf("filter = %+v", p)
	}
	if p := mustParam(t, ep, "ids", model.ParamInQuery); p.Style != "spaceDelimited" || p.Explode || p.Type != model.TypeArray {
		t.Errorf("ids = %+v, want explode false for a non-form style", p)
	}
	if p := mustParam(t, ep, "deep", model.ParamInQuery); p.Style != "deepObject" || !p.Explode {
		t.Errorf("deep = %+v", p)
	}
	if p := mustParam(t, ep, "id", model.ParamInQuery); !p.Required || p.Format != "uuid" || !p.Nullable {
		t.Errorf("id = %+v", p)
	}
}
