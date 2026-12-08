package normalize

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/sudabon/whiteknight/internal/model"
)

// Evidence rules of object inference.
const (
	rulePathSegment    = "path_segment"
	ruleResponseSchema = "response_schema"
	ruleComponentName  = "component_name"
	ruleOwnerField     = "owner_field"
	ruleTenantField    = "tenant_field"
	ruleParentPath     = "parent_path"
)

// objectOrigin marks heuristic inferences.
const objectOrigin = "heuristic"

var versionSegment = regexp.MustCompile(`^v[0-9]+$`)

// idSuffixes mark ID-like parameter names; matching is case-sensitive so words
// such as paid or valid do not qualify.
var idSuffixes = []string{"Id", "ID", "_id", "-id", "Uuid", "_uuid"}

// Field dictionaries, matched against lowercase names without "_" and "-".
var (
	ownerFieldNames  = []string{"ownerid", "owner", "userid", "createdby", "authorid", "accountid", "customerid", "memberid", "uid"}
	tenantFieldNames = []string{"tenantid", "tenant", "orgid", "organizationid", "organisationid", "workspaceid", "teamid", "companyid"}
)

type idParamAt struct {
	endpoint int
	param    string
}

type objectAcc struct {
	kind        string
	idParams    map[idParamAt]bool
	parents     map[model.ParentScope]bool
	schemaKeys  map[string]bool
	evidence    map[model.Evidence]bool
	pathMatch   bool
	schemaMatch bool
}

// inferObjects infers object kinds from path structure and schemas.
func (b *builder) inferObjects() {
	m := b.model
	acc := make(map[string]*objectAcc)
	get := func(kind string) *objectAcc {
		o, ok := acc[kind]
		if !ok {
			o = &objectAcc{
				kind:       kind,
				idParams:   make(map[idParamAt]bool),
				parents:    make(map[model.ParentScope]bool),
				schemaKeys: make(map[string]bool),
				evidence:   make(map[model.Evidence]bool),
			}
			acc[kind] = o
		}
		return o
	}
	for i, ep := range m.Endpoints {
		opPtr := b.opPtrs[i]
		segments := strings.Split(strings.Trim(ep.PathTemplate, "/"), "/")
		var chain []model.ParentScope
		endsWithID := false
		for j := 1; j < len(segments); j++ {
			name, isParam := templateSegment(segments[j])
			if !isParam || !isKindSegment(segments[j-1]) || !isIDParam(ep, name) {
				continue
			}
			kind := kindName(segments[j-1])
			if kind == "" {
				continue
			}
			o := get(kind)
			o.pathMatch = true
			o.idParams[idParamAt{i, name}] = true
			o.evidence[model.Evidence{Rule: rulePathSegment, Location: opPtr}] = true
			for _, parent := range chain {
				o.parents[parent] = true
				o.evidence[model.Evidence{Rule: ruleParentPath, Location: opPtr}] = true
			}
			chain = append(chain, model.ParentScope{Kind: kind, Param: name})
			endsWithID = j == len(segments)-1
		}
		if endsWithID && ep.Method == model.MethodGet && ep.RespSchema != nil && ep.RespSchema.Ref != "" {
			o := acc[chain[len(chain)-1].Kind]
			o.schemaKeys[ep.RespSchema.Ref] = true
			o.schemaMatch = true
			o.evidence[model.Evidence{Rule: ruleResponseSchema, Location: child(opPtr, "responses", ep.RespStatus)}] = true
		}
	}
	for _, key := range slices.Sorted(maps.Keys(m.Schemas)) {
		if strings.HasPrefix(key, "#") {
			continue
		}
		kind := kindName(key)
		if kind == "" {
			continue
		}
		o, ok := acc[kind]
		if !ok {
			// A schema alone suggests an object only when it carries an ID field.
			s := m.ResolveSchema(m.Schemas[key])
			if s == nil || s.Type != model.TypeObject || idField(m, kind, s) == "" {
				continue
			}
			o = get(kind)
		}
		o.schemaKeys[key] = true
		o.schemaMatch = true
		o.evidence[model.Evidence{Rule: ruleComponentName, Location: schemaPointer(key)}] = true
	}
	for _, kind := range slices.Sorted(maps.Keys(acc)) {
		m.Objects = append(m.Objects, b.objectType(acc[kind]))
	}
}

func (b *builder) objectType(o *objectAcc) model.ObjectType {
	m := b.model
	obj := model.ObjectType{Kind: o.kind, Origin: objectOrigin, Confidence: model.ConfidenceLow}
	switch {
	case o.pathMatch && o.schemaMatch:
		obj.Confidence = model.ConfidenceHigh
	case o.pathMatch:
		obj.Confidence = model.ConfidenceMedium
	}
	ids := slices.SortedFunc(maps.Keys(o.idParams), func(a, b idParamAt) int {
		return cmp.Or(cmp.Compare(a.endpoint, b.endpoint), strings.Compare(a.param, b.param))
	})
	for _, id := range ids {
		obj.IDParams = append(obj.IDParams, model.EndpointParamRef{EndpointID: m.Endpoints[id.endpoint].ID, Param: id.param})
	}
	obj.ParentScopes = slices.SortedFunc(maps.Keys(o.parents), func(a, b model.ParentScope) int {
		return cmp.Or(strings.Compare(a.Kind, b.Kind), strings.Compare(a.Param, b.Param))
	})
	obj.SchemaKeys = slices.Sorted(maps.Keys(o.schemaKeys))
	owners, tenants := make(map[string]bool), make(map[string]bool)
	for _, key := range obj.SchemaKeys {
		s := m.ResolveSchema(m.Schemas[key])
		if s == nil || s.Type != model.TypeObject {
			continue
		}
		if obj.IDField == "" {
			obj.IDField = idField(m, o.kind, s)
		}
		for _, prop := range s.Properties {
			if !isScalar(m.ResolveSchema(prop.Schema)) {
				continue
			}
			name := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(prop.Name))
			// The schema, not the property: merged allOf properties have no pointer of their own.
			loc := schemaPointer(key)
			if slices.Contains(ownerFieldNames, name) {
				owners[prop.Name] = true
				o.evidence[model.Evidence{Rule: ruleOwnerField, Location: loc}] = true
			}
			if slices.Contains(tenantFieldNames, name) {
				tenants[prop.Name] = true
				o.evidence[model.Evidence{Rule: ruleTenantField, Location: loc}] = true
			}
		}
	}
	if len(owners) > 0 {
		obj.OwnerFields = slices.Sorted(maps.Keys(owners))
	}
	if len(tenants) > 0 {
		obj.TenantFields = slices.Sorted(maps.Keys(tenants))
	}
	obj.Evidence = slices.SortedFunc(maps.Keys(o.evidence), func(a, b model.Evidence) int {
		return cmp.Or(strings.Compare(a.Rule, b.Rule), strings.Compare(a.Location, b.Location))
	})
	if len(obj.ParentScopes) == 0 {
		obj.ParentScopes = nil
	}
	if len(obj.SchemaKeys) == 0 {
		obj.SchemaKeys = nil
	}
	return obj
}

// templateSegment returns the variable name of a segment that is exactly "{name}".
func templateSegment(seg string) (string, bool) {
	if len(seg) < 3 || seg[0] != '{' || seg[len(seg)-1] != '}' || strings.ContainsAny(seg[1:len(seg)-1], "{}") {
		return "", false
	}
	return seg[1 : len(seg)-1], true
}

// isKindSegment reports whether a literal segment can name a kind; version
// segments (v1) and "api" cannot.
func isKindSegment(seg string) bool {
	if seg == "" || strings.ContainsAny(seg, "{}") {
		return false
	}
	lower := strings.ToLower(seg)
	return lower != "api" && !versionSegment.MatchString(lower)
}

// isIDParam reports whether the path parameter name of ep looks like an ID.
func isIDParam(ep model.Endpoint, name string) bool {
	switch strings.ToLower(name) {
	case "id", "uuid", "guid":
		return true
	}
	for _, suffix := range idSuffixes {
		if len(name) > len(suffix) && strings.HasSuffix(name, suffix) {
			return true
		}
	}
	for _, p := range ep.Params {
		if p.In == model.ParamInPath && p.Name == name {
			return p.Format == "uuid"
		}
	}
	return false
}

// idField returns the first scalar property among id, <kind>_id, <kind>Id and uuid.
func idField(m *model.CanonicalModel, kind string, s *model.Schema) string {
	for _, candidate := range []string{"id", kind + "_id", lowerCamel(kind) + "Id", "uuid"} {
		for _, prop := range s.Properties {
			if prop.Name == candidate && isScalar(m.ResolveSchema(prop.Schema)) {
				return candidate
			}
		}
	}
	return ""
}

func isScalar(s *model.Schema) bool {
	if s == nil {
		return false
	}
	switch s.Type {
	case model.TypeString, model.TypeInteger, model.TypeNumber, model.TypeBoolean:
		return true
	}
	return false
}

// schemaPointer returns the document location of a Schemas key.
func schemaPointer(key string) string {
	if strings.HasPrefix(key, "#") {
		return key
	}
	return pointer("components", "schemas", key)
}
