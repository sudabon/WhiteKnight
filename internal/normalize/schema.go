package normalize

import (
	"encoding/json"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/sudabon/whiteknight/internal/model"
)

// schemaKey returns the Schemas key of a local reference: the name for
// #/components/schemas/<name>, the canonical JSON Pointer otherwise.
func schemaKey(tokens []string) string {
	if len(tokens) == 3 && tokens[0] == "components" && tokens[1] == "schemas" {
		return tokens[2]
	}
	return pointer(tokens...)
}

// componentSchemas adds every components.schemas entry to the Schemas map,
// in name order so the result does not depend on key order.
func (b *builder) componentSchemas(components *node) error {
	schemas := components.get("schemas")
	if !schemas.isMapping() {
		return nil
	}
	for _, name := range slices.Sorted(slices.Values(schemas.keys)) {
		if err := b.namedSchema(name, schemas.get(name), pointer("components", "schemas", name)); err != nil {
			return err
		}
	}
	return nil
}

// namedSchema normalizes n into Schemas[key] unless it is already there or
// being normalized.
func (b *builder) namedSchema(key string, n *node, ptr string) error {
	if _, ok := b.model.Schemas[key]; ok || b.building[key] {
		return nil
	}
	b.building[key] = true
	s, err := b.schemaNode(n, ptr, 0)
	delete(b.building, key)
	if err != nil {
		return err
	}
	b.model.Schemas[key] = s
	return nil
}

func unresolvedSchema(ref string) *model.Schema {
	return &model.Schema{Type: model.TypeUnknown, Unresolved: true, UnresolvedRef: ref}
}

// schemaRef returns a named reference for the schema reference object n. The
// target is added to Schemas, so every reference resolves. A failed reference
// is reported and becomes an unresolved schema.
func (b *builder) schemaRef(n *node, ptr string) (*model.Schema, error) {
	ref, _ := refOf(n)
	if !strings.HasPrefix(ref, "#") {
		b.warn(WarnExternalRefUnresolved, ptr, "external reference %s is not resolved", quote(ref))
		return unresolvedSchema(ref), nil
	}
	tokens, ok := parseLocalRef(ref)
	if !ok {
		b.warn(WarnRefUnresolved, ptr, "reference %s is not a valid JSON Pointer", quote(ref))
		return unresolvedSchema(ref), nil
	}
	// Validate the whole chain at every use, so cycles and dangling hops are
	// reported where they are referenced.
	if _, _, ok := b.deref(n, ptr); !ok {
		return unresolvedSchema(ref), nil
	}
	key := schemaKey(tokens)
	if _, ok := b.model.Schemas[key]; ok || b.building[key] {
		return &model.Schema{Ref: key}, nil
	}
	target, targetPtr, _ := b.lookup(ref)
	if err := b.namedSchema(key, target, targetPtr); err != nil {
		return nil, err
	}
	return &model.Schema{Ref: key}, nil
}

// schemaNode normalizes the schema n at ptr; mergeDepth counts the allOf
// levels being merged around it.
func (b *builder) schemaNode(n *node, ptr string, mergeDepth int) (*model.Schema, error) {
	if err := b.budget.spend(1); err != nil {
		return nil, err
	}
	if _, isRef := refOf(n); isRef {
		return b.schemaRef(n, ptr)
	}
	if !n.isMapping() {
		// Boolean schemas (3.1) and malformed values carry no type information.
		return &model.Schema{Type: model.TypeUnknown}, nil
	}
	s := &model.Schema{Format: n.str("format"), Pattern: n.str("pattern"), Nullable: n.isTrue("nullable")}
	schemaType(s, n.get("type"))
	if err := b.schemaValues(s, n); err != nil {
		return nil, err
	}
	schemaConstraints(s, n)
	if props := n.get("properties"); props.isMapping() {
		for i, name := range props.keys {
			ps, err := b.schemaNode(props.vals[i], child(ptr, "properties", name), mergeDepth)
			if err != nil {
				return nil, err
			}
			s.Properties = append(s.Properties, model.Property{Name: name, Schema: ps})
		}
	}
	s.Required = n.stringList("required")
	if items := n.get("items"); items != nil {
		var err error
		if s.Items, err = b.schemaNode(items, child(ptr, "items"), mergeDepth); err != nil {
			return nil, err
		}
	}
	var err error
	if s.OneOf, err = b.schemaList(n.get("oneOf"), child(ptr, "oneOf"), mergeDepth); err != nil {
		return nil, err
	}
	if s.AnyOf, err = b.schemaList(n.get("anyOf"), child(ptr, "anyOf"), mergeDepth); err != nil {
		return nil, err
	}
	if all := n.get("allOf"); all.isSequence() {
		if err := b.mergeAllOf(s, all, child(ptr, "allOf"), mergeDepth); err != nil {
			return nil, err
		}
	}
	slices.SortStableFunc(s.Properties, func(a, b model.Property) int { return strings.Compare(a.Name, b.Name) })
	s.Properties = slices.CompactFunc(s.Properties, func(a, b model.Property) bool { return a.Name == b.Name })
	if len(s.Required) > 0 {
		slices.Sort(s.Required)
		s.Required = slices.Compact(s.Required)
	}
	if s.Type == "" {
		switch {
		case len(s.Properties) > 0:
			s.Type = model.TypeObject
		case s.Items != nil:
			s.Type = model.TypeArray
		default:
			s.Type = model.TypeUnknown
		}
	}
	return s, nil
}

func (b *builder) schemaList(list *node, ptr string, mergeDepth int) ([]*model.Schema, error) {
	if !list.isSequence() {
		return nil, nil
	}
	var out []*model.Schema
	for i, item := range list.items {
		s, err := b.schemaNode(item, childIndex(ptr, i), mergeDepth)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// mergeAllOf merges the allOf members into s: properties and required become
// unions, and other unset fields take the members' values.
func (b *builder) mergeAllOf(s *model.Schema, list *node, ptr string, depth int) error {
	for i, member := range list.items {
		memberPtr := childIndex(ptr, i)
		if depth >= b.lim.MaxAllOfDepth {
			b.warn(WarnSchemaTruncated, memberPtr, "allOf nesting exceeds the limit of %d; the rest is not merged", b.lim.MaxAllOfDepth)
			return nil
		}
		target, targetPtr, ok := b.deref(member, memberPtr)
		if !ok {
			continue
		}
		if b.merging[target] {
			b.warn(WarnSchemaTruncated, memberPtr, "allOf member refers back to a schema being merged; it is not merged again")
			continue
		}
		b.merging[target] = true
		src, err := b.schemaNode(target, targetPtr, depth+1)
		delete(b.merging, target)
		if err != nil {
			return err
		}
		mergeSchema(s, src)
	}
	return nil
}

func mergeSchema(dst, src *model.Schema) {
	if dst.Type == "" && src.Type != model.TypeUnknown {
		dst.Type = src.Type
	}
	if dst.Types == nil {
		dst.Types = src.Types
	}
	if dst.Format == "" {
		dst.Format = src.Format
	}
	if dst.Enum == nil {
		dst.Enum = src.Enum
	}
	dst.Properties = append(dst.Properties, src.Properties...)
	dst.Required = append(dst.Required, src.Required...)
	if dst.Items == nil {
		dst.Items = src.Items
	}
	if dst.OneOf == nil {
		dst.OneOf = src.OneOf
	}
	if dst.AnyOf == nil {
		dst.AnyOf = src.AnyOf
	}
	if dst.MinLength == nil {
		dst.MinLength = src.MinLength
	}
	if dst.MaxLength == nil {
		dst.MaxLength = src.MaxLength
	}
	if dst.MinItems == nil {
		dst.MinItems = src.MinItems
	}
	if dst.MaxItems == nil {
		dst.MaxItems = src.MaxItems
	}
	if dst.Minimum == nil {
		dst.Minimum, dst.ExclusiveMinimum = src.Minimum, src.ExclusiveMinimum
	}
	if dst.Maximum == nil {
		dst.Maximum, dst.ExclusiveMaximum = src.Maximum, src.ExclusiveMaximum
	}
	if dst.Pattern == "" {
		dst.Pattern = src.Pattern
	}
	if dst.Example == nil {
		dst.Example = src.Example
	}
	if dst.Default == nil {
		dst.Default = src.Default
	}
}

// schemaType sets the normalized type: 3.0 nullable and a "null" member of a
// 3.1 type list both become Nullable; several non-null types become unknown
// with the list kept in Types.
func schemaType(s *model.Schema, t *node) {
	switch {
	case t == nil:
	case t.kind == scalarNode:
		if t.value == "null" {
			s.Type, s.Nullable = model.TypeUnknown, true
		} else {
			s.Type = typeName(t.value)
		}
	case t.kind == sequenceNode:
		var all, nonNull []string
		for _, item := range t.items {
			if item.kind != scalarNode {
				continue
			}
			all = append(all, item.value)
			if item.value == "null" {
				s.Nullable = true
			} else if !slices.Contains(nonNull, item.value) {
				nonNull = append(nonNull, item.value)
			}
		}
		switch len(nonNull) {
		case 0:
			s.Type = model.TypeUnknown
		case 1:
			s.Type = typeName(nonNull[0])
		default:
			s.Type, s.Types = model.TypeUnknown, all
		}
	default:
		s.Type = model.TypeUnknown
	}
}

func typeName(t string) string {
	switch t {
	case model.TypeString, model.TypeInteger, model.TypeNumber, model.TypeBoolean, model.TypeArray, model.TypeObject:
		return t
	}
	return model.TypeUnknown
}

// schemaValues sets enum, example (or the first of a 3.1 examples list) and
// default. A null example or default counts as absent.
func (b *builder) schemaValues(s *model.Schema, n *node) error {
	if enum := n.get("enum"); enum.isSequence() {
		for _, item := range enum.items {
			v, err := b.jsonValue(item)
			if err != nil {
				return err
			}
			s.Enum = append(s.Enum, v)
		}
	}
	example := n.get("example")
	if example == nil || isNull(example) {
		if examples := n.get("examples"); examples.isSequence() && len(examples.items) > 0 {
			example = examples.items[0]
		}
	}
	var err error
	if example != nil && !isNull(example) {
		if s.Example, err = b.jsonValue(example); err != nil {
			return err
		}
	}
	if def := n.get("default"); def != nil && !isNull(def) {
		if s.Default, err = b.jsonValue(def); err != nil {
			return err
		}
	}
	return nil
}

func isNull(n *node) bool {
	return n.kind == scalarNode && n.tag == "!!null"
}

func schemaConstraints(s *model.Schema, n *node) {
	s.MinLength, s.MaxLength = intValue(n.get("minLength")), intValue(n.get("maxLength"))
	s.MinItems, s.MaxItems = intValue(n.get("minItems")), intValue(n.get("maxItems"))
	s.Minimum, s.Maximum = floatValue(n.get("minimum")), floatValue(n.get("maximum"))
	if v := n.get("exclusiveMinimum"); v != nil {
		if v.tag == "!!bool" {
			s.ExclusiveMinimum = s.Minimum != nil && strings.EqualFold(v.value, "true")
		} else if f := floatValue(v); f != nil && (s.Minimum == nil || *f >= *s.Minimum) {
			s.Minimum, s.ExclusiveMinimum = f, true
		}
	}
	if v := n.get("exclusiveMaximum"); v != nil {
		if v.tag == "!!bool" {
			s.ExclusiveMaximum = s.Maximum != nil && strings.EqualFold(v.value, "true")
		} else if f := floatValue(v); f != nil && (s.Maximum == nil || *f <= *s.Maximum) {
			s.Maximum, s.ExclusiveMaximum = f, true
		}
	}
}

// number parses an !!int or !!float scalar.
func number(n *node) (float64, bool) {
	if n == nil || n.kind != scalarNode || (n.tag != "!!int" && n.tag != "!!float") {
		return 0, false
	}
	if f, err := strconv.ParseFloat(n.value, 64); err == nil && !math.IsInf(f, 0) && !math.IsNaN(f) {
		return f, true
	}
	if i, ok := parseInt(n.value); ok {
		return float64(i), true
	}
	return 0, false
}

func floatValue(n *node) *float64 {
	if f, ok := number(n); ok {
		return &f
	}
	return nil
}

func intValue(n *node) *int64 {
	f, ok := number(n)
	if !ok || f != math.Trunc(f) || f < math.MinInt64 || f >= math.MaxInt64 {
		return nil
	}
	i := int64(f)
	return &i
}

// parseInt parses a YAML 1.2 integer: decimal first (so 017 is 17), then the
// 0x, 0o and 0b forms.
func parseInt(s string) (int64, bool) {
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return i, true
	}
	if i, err := strconv.ParseInt(s, 0, 64); err == nil {
		return i, true
	}
	return 0, false
}

// jsonValue converts n to compact JSON with sorted object keys, charging the
// visited nodes to the budget.
func (b *builder) jsonValue(n *node) (json.RawMessage, error) {
	v, err := b.plainValue(n)
	if err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

func (b *builder) plainValue(n *node) (any, error) {
	if err := b.budget.spend(1); err != nil {
		return nil, err
	}
	switch n.kind {
	case sequenceNode:
		out := make([]any, len(n.items))
		for i, item := range n.items {
			v, err := b.plainValue(item)
			if err != nil {
				return nil, err
			}
			out[i] = v
		}
		return out, nil
	case mappingNode:
		out := make(map[string]any, len(n.keys))
		for i, k := range n.keys {
			v, err := b.plainValue(n.vals[i])
			if err != nil {
				return nil, err
			}
			out[k] = v
		}
		return out, nil
	}
	return scalarValue(n), nil
}

func scalarValue(n *node) any {
	switch n.tag {
	case "!!null":
		return nil
	case "!!bool":
		if v, err := strconv.ParseBool(n.value); err == nil {
			return v
		}
	case "!!int":
		if i, ok := parseInt(n.value); ok {
			return json.Number(strconv.FormatInt(i, 10))
		}
		if u, err := strconv.ParseUint(n.value, 10, 64); err == nil {
			return json.Number(strconv.FormatUint(u, 10))
		}
	case "!!float":
		if f, err := strconv.ParseFloat(n.value, 64); err == nil && !math.IsInf(f, 0) && !math.IsNaN(f) {
			return f
		}
	}
	return n.value
}
