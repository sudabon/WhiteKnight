package normalize

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/model"
)

// schemaDoc places a schema under components.schemas.S of a minimal document.
func schemaDoc(version func(string) string, schema string) string {
	return version("paths:\n  /a: {get: {responses: {'200': {description: ok}}}}\ncomponents:\n  schemas:\n" + schema)
}

func TestSchema_NullableEquivalence(t *testing.T) {
	m30 := mustNormalize(t, schemaDoc(doc30, "    S: {type: integer, format: int64, nullable: true}\n"))
	m31 := mustNormalize(t, schemaDoc(doc31, "    S: {type: [integer, 'null'], format: int64}\n"))
	want := &model.Schema{Type: model.TypeInteger, Format: "int64", Nullable: true}
	for name, got := range map[string]*model.Schema{"3.0": m30.Schemas["S"], "3.1": m31.Schemas["S"]} {
		if !equalJSON(t, got, want) {
			t.Errorf("%s schema = %+v, want %+v", name, got, want)
		}
	}
}

func TestSchema_TypeLists(t *testing.T) {
	m := mustNormalize(t, schemaDoc(doc31, `    Multi: {type: [string, integer, 'null']}
    OnlyNull: {type: 'null'}
    Odd: {type: date}
    Bool: true
`))
	if s := m.Schemas["Multi"]; s.Type != model.TypeUnknown || !s.Nullable || !slices.Equal(s.Types, []string{"string", "integer", "null"}) {
		t.Errorf("Multi = %+v, want unknown with the original types", s)
	}
	if s := m.Schemas["OnlyNull"]; s.Type != model.TypeUnknown || !s.Nullable {
		t.Errorf("OnlyNull = %+v", s)
	}
	if s := m.Schemas["Odd"]; s.Type != model.TypeUnknown {
		t.Errorf("Odd = %+v", s)
	}
	if s := m.Schemas["Bool"]; s.Type != model.TypeUnknown {
		t.Errorf("Bool = %+v", s)
	}
}

func TestSchema_AllOfMerge(t *testing.T) {
	m := mustNormalize(t, schemaDoc(doc30, `    Base:
      type: object
      required: [id]
      properties: {id: {type: integer}}
    Named:
      allOf:
        - $ref: '#/components/schemas/Base'
        - properties: {name: {type: string}}
`))
	s := m.Schemas["Named"]
	var names []string
	for _, p := range s.Properties {
		names = append(names, p.Name)
	}
	if s.Type != model.TypeObject || !slices.Equal(names, []string{"id", "name"}) || !slices.Equal(s.Required, []string{"id"}) {
		t.Errorf("Named = %+v, want object with id and name, required [id]", s)
	}
}

func TestSchema_InferredType(t *testing.T) {
	m := mustNormalize(t, schemaDoc(doc30, `    Obj: {properties: {a: {type: string}}}
    Arr: {items: {type: string}}
    Any: {description: anything}
`))
	for key, want := range map[string]string{"Obj": model.TypeObject, "Arr": model.TypeArray, "Any": model.TypeUnknown} {
		if got := m.Schemas[key].Type; got != want {
			t.Errorf("%s type = %q, want %q", key, got, want)
		}
	}
}

func TestSchema_RecursiveCategory(t *testing.T) {
	m := mustNormalize(t, schemaDoc(doc30, `    Category:
      type: object
      properties:
        name: {type: string}
        children:
          type: array
          items: {$ref: '#/components/schemas/Category'}
`))
	c := m.Schemas["Category"]
	if c == nil || len(c.Properties) != 2 || c.Properties[0].Name != "children" {
		t.Fatalf("Category = %+v", c)
	}
	children := c.Properties[0].Schema
	if children.Type != model.TypeArray || children.Items == nil || children.Items.Ref != "Category" {
		t.Errorf("children = %+v, want items referring to Category", children)
	}
	if m.ResolveSchema(children.Items) != c {
		t.Error("children.items does not resolve to Category")
	}
}

func TestSchema_AllOfTruncated(t *testing.T) {
	var sb strings.Builder
	for i := range 40 {
		sb.WriteString("    S" + strconv.Itoa(i) + ": {allOf: [{$ref: '#/components/schemas/S" + strconv.Itoa(i+1) + "'}], properties: {p" + strconv.Itoa(i) + ": {type: string}}}\n")
	}
	sb.WriteString("    S40: {type: object, properties: {last: {type: string}}}\n")
	m := mustNormalize(t, schemaDoc(doc30, sb.String()))
	if countWarnings(m, WarnSchemaTruncated) == 0 {
		t.Fatalf("no schema_truncated warning: %+v", m.Warnings)
	}
	s0 := m.Schemas["S0"]
	if len(s0.Properties) != 33 {
		t.Errorf("S0 has %d properties, want 33 (its own and 32 merged levels)", len(s0.Properties))
	}
	// A self-referencing allOf ends with a warning too.
	m = mustNormalize(t, schemaDoc(doc30, "    Loop: {allOf: [{$ref: '#/components/schemas/Loop'}, {properties: {x: {type: string}}}]}\n"))
	if countWarnings(m, WarnSchemaTruncated) == 0 {
		t.Errorf("no schema_truncated warning for a self-referencing allOf: %+v", m.Warnings)
	}
}

func TestSchema_Constraints(t *testing.T) {
	m30 := mustNormalize(t, schemaDoc(doc30, `    S:
      type: object
      required: [b, a, b]
      properties:
        str: {type: string, minLength: 1, maxLength: 0x10, pattern: '^[a-z]+$', enum: [x, y], default: x, example: y}
        num: {type: number, minimum: 1.5, maximum: 10, exclusiveMinimum: true}
        arr: {type: array, minItems: 1, maxItems: 5, items: {type: integer}}
        alt: {oneOf: [{type: string}, {type: integer}], anyOf: [{type: boolean}]}
`))
	s := m30.Schemas["S"]
	if !slices.Equal(s.Required, []string{"a", "b"}) {
		t.Errorf("required = %v", s.Required)
	}
	props := map[string]*model.Schema{}
	for _, p := range s.Properties {
		props[p.Name] = p.Schema
	}
	str := props["str"]
	if *str.MinLength != 1 || *str.MaxLength != 16 || str.Pattern != "^[a-z]+$" || len(str.Enum) != 2 ||
		string(str.Default) != `"x"` || string(str.Example) != `"y"` {
		t.Errorf("str = %+v", str)
	}
	num := props["num"]
	if *num.Minimum != 1.5 || !num.ExclusiveMinimum || *num.Maximum != 10 || num.ExclusiveMaximum {
		t.Errorf("num = %+v", num)
	}
	if arr := props["arr"]; *arr.MinItems != 1 || *arr.MaxItems != 5 || arr.Items.Type != model.TypeInteger {
		t.Errorf("arr = %+v", arr)
	}
	if alt := props["alt"]; len(alt.OneOf) != 2 || len(alt.AnyOf) != 1 || alt.Type != model.TypeUnknown {
		t.Errorf("alt = %+v", alt)
	}
	// 3.1 numeric exclusive bounds normalize to the same form as 3.0 boolean ones.
	m31 := mustNormalize(t, schemaDoc(doc31, "    S: {type: number, exclusiveMinimum: 1.5, maximum: 10}\n"))
	if got := m31.Schemas["S"]; !equalJSON(t, got, &model.Schema{Type: model.TypeNumber, Minimum: num.Minimum, ExclusiveMinimum: true, Maximum: num.Maximum}) {
		t.Errorf("3.1 bounds = %+v", got)
	}
	// 3.1 examples lists give the schema example.
	if got := mustNormalize(t, schemaDoc(doc31, "    S: {type: string, examples: [first, second]}\n")).Schemas["S"]; string(got.Example) != `"first"` {
		t.Errorf("example = %s", got.Example)
	}
}

func TestSchema_AllComponentsListed(t *testing.T) {
	m := mustNormalize(t, schemaDoc(doc30, "    Unused: {type: string}\n    Other: {$ref: '#/components/schemas/Unused'}\n"))
	if m.Schemas["Unused"] == nil || m.Schemas["Other"] == nil || m.Schemas["Other"].Ref != "Unused" {
		t.Errorf("Schemas = %+v", m.Schemas)
	}
	assertRefsResolve(t, m)
}
