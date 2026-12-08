package normalize

import (
	"cmp"
	"encoding/json"
	"slices"
	"strings"

	"github.com/sudabon/whiteknight/internal/model"
)

// paramRank orders parameters by location.
var paramRank = map[string]int{
	model.ParamInPath:   0,
	model.ParamInQuery:  1,
	model.ParamInHeader: 2,
	model.ParamInCookie: 3,
	model.ParamInBody:   4,
}

type paramKey struct{ name, in string }

// params merges the path item and operation parameters (the operation wins on
// the same name and location), adds undeclared template variables, and orders
// the result: path parameters as in the template, the others by name.
func (b *builder) params(e pathEntry, op *node, opPtr string) ([]model.Param, error) {
	merged := make(map[paramKey]model.Param)
	add := func(list *node, ptr string) error {
		if list == nil {
			return nil
		}
		if !list.isSequence() {
			return newError(CodeInvalidStructure, ptr, "parameters must be a list")
		}
		for i, item := range list.items {
			p, ok, err := b.param(item, childIndex(ptr, i))
			if err != nil {
				return err
			}
			if ok {
				merged[paramKey{p.Name, p.In}] = p
			}
		}
		return nil
	}
	if err := add(e.item.field("parameters"), child(e.ptr, "parameters")); err != nil {
		return nil, err
	}
	if err := add(op.field("parameters"), child(opPtr, "parameters")); err != nil {
		return nil, err
	}
	vars := templateVars(e.path)
	for _, v := range vars {
		k := paramKey{v, model.ParamInPath}
		if _, ok := merged[k]; ok {
			continue
		}
		merged[k] = model.Param{Name: v, In: model.ParamInPath, Type: model.TypeString, Required: true, Style: "simple"}
		b.warn(WarnPathParamUndeclared, opPtr, "path parameter %s is not declared; it is assumed to be a required string", quote(v))
	}
	out := make([]model.Param, 0, len(merged))
	for _, p := range merged {
		out = append(out, p)
	}
	position := func(p model.Param) int {
		if i := slices.Index(vars, p.Name); i >= 0 && p.In == model.ParamInPath {
			return i
		}
		return len(vars)
	}
	slices.SortFunc(out, func(a, b model.Param) int {
		return cmp.Or(
			cmp.Compare(paramRank[a.In], paramRank[b.In]),
			cmp.Compare(position(a), position(b)),
			strings.Compare(a.Name, b.Name),
		)
	})
	return out, nil
}

// param converts one parameter. It returns ok=false for parameters excluded
// by a failed reference and for the Accept, Content-Type and Authorization
// headers, which OpenAPI ignores.
func (b *builder) param(n *node, ptr string) (model.Param, bool, error) {
	n, ptr, ok := b.deref(n, ptr)
	if !ok {
		return model.Param{}, false, nil
	}
	if !n.isMapping() {
		return model.Param{}, false, newError(CodeInvalidStructure, ptr, "a parameter must be a mapping")
	}
	name, in := n.str("name"), n.str("in")
	if name == "" {
		return model.Param{}, false, newError(CodeInvalidStructure, ptr, "a parameter must have a name")
	}
	if in == "" {
		return model.Param{}, false, newError(CodeInvalidStructure, ptr, "parameter %s has no in", quote(name))
	}
	if _, valid := paramRank[in]; !valid || in == model.ParamInBody {
		return model.Param{}, false, newError(CodeInvalidStructure, ptr, "parameter %s has an unsupported in %s", quote(name), quote(in))
	}
	if in == model.ParamInHeader {
		switch strings.ToLower(name) {
		case "accept", "content-type", "authorization":
			return model.Param{}, false, nil
		}
	}
	p := model.Param{Name: name, In: in, Required: in == model.ParamInPath || n.isTrue("required")}
	schema, schemaPtr := n.get("schema"), child(ptr, "schema")
	if content := n.get("content"); schema == nil && content.isMapping() && len(content.keys) > 0 {
		mt, ok := selectMediaType(content.keys)
		if !ok {
			mt = slices.Min(content.keys)
		}
		schema, schemaPtr = content.get(mt).get("schema"), child(ptr, "content", mt, "schema")
	}
	if schema != nil {
		var err error
		if p.Schema, err = b.schemaNode(schema, schemaPtr, 0); err != nil {
			return p, false, err
		}
	}
	setParamType(&p, b.model.ResolveSchema(p.Schema))
	p.Style = n.str("style")
	if p.Style == "" {
		p.Style = "simple"
		if in == model.ParamInQuery || in == model.ParamInCookie {
			p.Style = "form"
		}
	}
	if explode, ok := n.boolean("explode"); ok {
		p.Explode = explode
	} else {
		p.Explode = p.Style == "form"
	}
	var err error
	p.Example, p.ExampleSource, err = b.paramExample(n, ptr, b.model.ResolveSchema(p.Schema))
	return p, true, err
}

func setParamType(p *model.Param, s *model.Schema) {
	p.Type = model.TypeUnknown
	if s == nil {
		return
	}
	if s.Type != "" {
		p.Type = s.Type
	}
	p.Format, p.Nullable = s.Format, s.Nullable
}

// paramExample selects the example value: the parameter's example, the first
// of its examples by key byte order, then the schema's example, default and
// first enum value. Null examples count as absent.
func (b *builder) paramExample(n *node, ptr string, schema *model.Schema) (json.RawMessage, string, error) {
	if v := n.get("example"); v != nil && !isNull(v) {
		j, err := b.jsonValue(v)
		return j, model.ExampleFromExample, err
	}
	if examples := n.get("examples"); examples.isMapping() {
		for _, k := range slices.Sorted(slices.Values(examples.keys)) {
			ex, _, ok := b.deref(examples.get(k), child(ptr, "examples", k))
			if !ok {
				continue
			}
			if v := ex.get("value"); v != nil && !isNull(v) {
				j, err := b.jsonValue(v)
				return j, model.ExampleFromExamples, err
			}
		}
	}
	j, source := schemaExample(schema)
	return j, source, nil
}

func schemaExample(s *model.Schema) (json.RawMessage, string) {
	switch {
	case s == nil:
		return nil, ""
	case s.Example != nil:
		return s.Example, model.ExampleFromSchemaExample
	case s.Default != nil:
		return s.Default, model.ExampleFromDefault
	case len(s.Enum) > 0:
		return s.Enum[0], model.ExampleFromEnum
	}
	return nil, ""
}
