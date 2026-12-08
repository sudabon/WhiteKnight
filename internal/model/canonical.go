package model

import (
	"encoding/json"
	"slices"
)

// CanonicalModel holds the normalized API structure and source associations.
//
// The OpenAPI normalizer (internal/normalize) fills every field except
// DataFlows and the endpoints' Handler, which the investigation pipeline adds.
// The model has no timestamps, so identical input yields identical JSON.
type CanonicalModel struct {
	// SpecVersion is the OpenAPI version as written in the document (for example 3.0.3).
	SpecVersion string `json:"spec_version,omitempty"`
	// SourceSHA256 is the lowercase hex SHA-256 digest of the original document bytes.
	SourceSHA256 string `json:"source_sha256,omitempty"`
	// NormalizerVersion identifies the normalizer behavior that produced the model.
	NormalizerVersion string `json:"normalizer_version,omitempty"`
	// Endpoints are ordered by path template bytes, then by the fixed method order.
	Endpoints []Endpoint `json:"endpoints"`
	// AuthSchemes are ordered by name bytes.
	AuthSchemes []AuthScheme `json:"auth_schemes"`
	// Objects are ordered by kind.
	Objects   []ObjectType `json:"objects"`
	DataFlows []DataFlow   `json:"data_flows"`
	// Servers are the root-level servers in declaration order.
	Servers []Server `json:"servers"`
	// Schemas holds every named schema; Schema.Ref values are keys of this map.
	// "#/components/schemas/<name>" is keyed by <name>, any other target by its
	// JSON Pointer ("#/...").
	Schemas map[string]*Schema `json:"schemas"`
	// Warnings are ordered by location, then code.
	Warnings []Warning `json:"warnings"`
}

// EndpointByID returns the endpoint with the given ID, if it exists.
func (m *CanonicalModel) EndpointByID(id string) (*Endpoint, bool) {
	if m != nil && id != "" {
		for i := range m.Endpoints {
			if m.Endpoints[i].ID == id {
				return &m.Endpoints[i], true
			}
		}
	}
	return nil, false
}

// ResolveSchema follows named references through m.Schemas and returns the
// first schema that is not a reference. It returns s itself when s is not a
// reference, and nil when s is nil, a key is missing, or the references form a
// cycle. It always terminates, including on self- and mutually referencing keys.
func (m *CanonicalModel) ResolveSchema(s *Schema) *Schema {
	if s == nil || s.Ref == "" {
		return s
	}
	if m == nil {
		return nil
	}
	seen := make(map[string]bool)
	for s != nil && s.Ref != "" {
		if seen[s.Ref] {
			return nil
		}
		seen[s.Ref] = true
		s = m.Schemas[s.Ref]
	}
	return s
}

// HTTP methods of endpoints, in the fixed order used to sort endpoints of a path.
const (
	MethodGet     = "GET"
	MethodHead    = "HEAD"
	MethodPost    = "POST"
	MethodPut     = "PUT"
	MethodPatch   = "PATCH"
	MethodDelete  = "DELETE"
	MethodOptions = "OPTIONS"
	MethodTrace   = "TRACE"
)

// Endpoint is one operation: an HTTP method on a path template.
type Endpoint struct {
	// ID is the method and the path template joined by one space, for example "GET /orders/{id}".
	ID           string `json:"id"`
	Method       string `json:"method"`
	PathTemplate string `json:"path_template"`
	OperationID  string `json:"operation_id,omitempty"`
	Summary      string `json:"summary,omitempty"`
	Description  string `json:"description,omitempty"`
	// Tags are in declaration order.
	Tags       []string `json:"tags,omitempty"`
	Deprecated bool     `json:"deprecated,omitempty"`
	// Params are ordered by location (path, query, header, cookie, body); path
	// parameters follow the template, the others are ordered by name.
	Params          []Param `json:"params"`
	ReqBodyRequired bool    `json:"req_body_required,omitempty"`
	ReqMediaType    string  `json:"req_media_type,omitempty"`
	ReqSchema       *Schema `json:"req_schema,omitempty"`
	// RespStatus is the primary response: the smallest 2xx status, else 2XX, else default.
	RespStatus    string  `json:"resp_status,omitempty"`
	RespMediaType string  `json:"resp_media_type,omitempty"`
	RespSchema    *Schema `json:"resp_schema,omitempty"`
	// ResponseStatuses lists every defined status in byte order.
	ResponseStatuses []string `json:"response_statuses,omitempty"`
	// AuthRequired is the authorization requirement stated by the OpenAPI document.
	AuthRequired AuthRequirement `json:"auth_required"`
	// AuthInferred is an LLM estimate kept apart from AuthRequired; nil when absent.
	AuthInferred *InferredAuth `json:"auth_inferred,omitempty"`
	// Servers are the effective servers: the operation's, else the path item's, else the root's.
	Servers []Server `json:"servers,omitempty"`
	// Handler is the implementing source location, added by static analysis.
	Handler *SourceLocation `json:"handler,omitempty"`
}

// Parameter locations.
const (
	ParamInPath   = "path"
	ParamInQuery  = "query"
	ParamInHeader = "header"
	ParamInCookie = "cookie"
	ParamInBody   = "body"
)

// Example value sources, in selection priority order.
const (
	ExampleFromExample       = "example"
	ExampleFromExamples      = "examples"
	ExampleFromSchemaExample = "schema_example"
	ExampleFromDefault       = "default"
	ExampleFromEnum          = "enum"
)

// Param is a request parameter. Body parameters are the top-level properties
// of an object request body.
type Param struct {
	Name     string `json:"name"`
	In       string `json:"in"`
	Type     string `json:"type"`
	Format   string `json:"format,omitempty"`
	Nullable bool   `json:"nullable,omitempty"`
	Required bool   `json:"required"`
	// Style and Explode carry the OpenAPI defaults when unspecified; both are
	// empty for body parameters.
	Style   string  `json:"style,omitempty"`
	Explode bool    `json:"explode"`
	Schema  *Schema `json:"schema,omitempty"`
	// Example is the selected example value as compact JSON; ExampleSource tells where it came from.
	Example       json.RawMessage `json:"example,omitempty"`
	ExampleSource string          `json:"example_source,omitempty"`
}

// Normalized schema types.
const (
	TypeString  = "string"
	TypeInteger = "integer"
	TypeNumber  = "number"
	TypeBoolean = "boolean"
	TypeArray   = "array"
	TypeObject  = "object"
	TypeUnknown = "unknown"
)

// Schema is a normalized schema. A schema with Ref set is a named reference to
// CanonicalModel.Schemas and carries no other field; resolve it with ResolveSchema.
type Schema struct {
	// Type is one of the Type* constants; empty only for references.
	Type string `json:"type,omitempty"`
	// Types keeps the original 3.1 type list when it has several non-null types.
	Types    []string          `json:"types,omitempty"`
	Format   string            `json:"format,omitempty"`
	Nullable bool              `json:"nullable,omitempty"`
	Enum     []json.RawMessage `json:"enum,omitempty"`
	// Properties are ordered by name; Required is sorted.
	Properties []Property `json:"properties,omitempty"`
	Required   []string   `json:"required,omitempty"`
	Items      *Schema    `json:"items,omitempty"`
	OneOf      []*Schema  `json:"one_of,omitempty"`
	AnyOf      []*Schema  `json:"any_of,omitempty"`
	// Ref is the key of the referenced schema in CanonicalModel.Schemas.
	Ref string `json:"ref,omitempty"`
	// Unresolved marks a schema whose reference could not be resolved;
	// UnresolvedRef is the reference as written.
	Unresolved    bool   `json:"unresolved,omitempty"`
	UnresolvedRef string `json:"unresolved_ref,omitempty"`
	MinLength     *int64 `json:"min_length,omitempty"`
	MaxLength     *int64 `json:"max_length,omitempty"`
	MinItems      *int64 `json:"min_items,omitempty"`
	MaxItems      *int64 `json:"max_items,omitempty"`
	// Minimum and Maximum are the bounds; the Exclusive flags make them exclusive
	// (3.0 boolean and 3.1 numeric exclusive keywords normalize to the same form).
	Minimum          *float64 `json:"minimum,omitempty"`
	Maximum          *float64 `json:"maximum,omitempty"`
	ExclusiveMinimum bool     `json:"exclusive_minimum,omitempty"`
	ExclusiveMaximum bool     `json:"exclusive_maximum,omitempty"`
	Pattern          string   `json:"pattern,omitempty"`
	// Example is the schema's example (or the first of its examples) as compact JSON.
	Example json.RawMessage `json:"example,omitempty"`
	// Default is the schema's default value as compact JSON.
	Default json.RawMessage `json:"default,omitempty"`
}

// Property is a named property of an object schema.
type Property struct {
	Name   string  `json:"name"`
	Schema *Schema `json:"schema"`
}

// Security scheme types.
const (
	AuthTypeAPIKey        = "apiKey"
	AuthTypeHTTP          = "http"
	AuthTypeOAuth2        = "oauth2"
	AuthTypeOpenIDConnect = "openIdConnect"
	AuthTypeMutualTLS     = "mutualTLS"
)

// AuthScheme is a security scheme of components.securitySchemes. URLs are
// kept as values and never fetched.
type AuthScheme struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// In and ParamName are the location and name of an apiKey.
	In        string `json:"in,omitempty"`
	ParamName string `json:"param_name,omitempty"`
	// Scheme (lowercase) and BearerFormat describe http schemes.
	Scheme       string `json:"scheme,omitempty"`
	BearerFormat string `json:"bearer_format,omitempty"`
	// Flows are the oauth2 flows ordered by type.
	Flows            []OAuthFlow `json:"flows,omitempty"`
	OpenIDConnectURL string      `json:"open_id_connect_url,omitempty"`
}

// OAuthFlow is one oauth2 flow.
type OAuthFlow struct {
	// Type is implicit, password, clientCredentials or authorizationCode.
	Type             string `json:"type"`
	AuthorizationURL string `json:"authorization_url,omitempty"`
	TokenURL         string `json:"token_url,omitempty"`
	RefreshURL       string `json:"refresh_url,omitempty"`
	// Scopes are the scope names in byte order.
	Scopes []string `json:"scopes,omitempty"`
}

// AuthStatus is the state of an authorization requirement.
type AuthStatus string

// Authorization requirement states.
const (
	AuthStatusRequired    AuthStatus = "required"
	AuthStatusOptional    AuthStatus = "optional"
	AuthStatusNone        AuthStatus = "none"
	AuthStatusUnspecified AuthStatus = "unspecified"
)

// Origins of an authorization requirement.
const (
	AuthOriginOperation   = "openapi_operation"
	AuthOriginRoot        = "openapi_root"
	AuthOriginUnspecified = "unspecified"
	AuthOriginLLM         = "llm"
)

// AuthRequirement is the authorization requirement of an endpoint as stated by
// the OpenAPI document. Any one of Alternatives satisfies it; an empty
// alternative means anonymous access.
type AuthRequirement struct {
	Status       AuthStatus            `json:"status"`
	Alternatives [][]SchemeRequirement `json:"alternatives,omitempty"`
	Origin       string                `json:"origin"`
}

// SchemeRequirement is one security scheme of an alternative, with its scopes.
type SchemeRequirement struct {
	Scheme string   `json:"scheme"`
	Scopes []string `json:"scopes,omitempty"`
}

// Schemes returns the distinct scheme names of all alternatives in byte order.
func (r AuthRequirement) Schemes() []string {
	var out []string
	for _, alt := range r.Alternatives {
		for _, req := range alt {
			out = append(out, req.Scheme)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Scopes returns the distinct scopes of all alternatives in byte order.
func (r AuthRequirement) Scopes() []string {
	var out []string
	for _, alt := range r.Alternatives {
		for _, req := range alt {
			out = append(out, req.Scopes...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// InferredAuth is an estimated authorization requirement. It is advisory and
// never replaces AuthRequirement.
type InferredAuth struct {
	// Status is required or none.
	Status    AuthStatus `json:"status"`
	Schemes   []string   `json:"schemes,omitempty"`
	Roles     []string   `json:"roles,omitempty"`
	Rationale string     `json:"rationale,omitempty"`
	// Origin is "llm".
	Origin string `json:"origin"`
}

// Server levels.
const (
	ServerLevelRoot      = "root"
	ServerLevelPath      = "path"
	ServerLevelOperation = "operation"
)

// Server is a declared server. URLs are kept as values and never contacted.
type Server struct {
	// URL is the declared URL; ResolvedURL replaces variables with their defaults.
	URL         string `json:"url"`
	ResolvedURL string `json:"resolved_url,omitempty"`
	// Host is empty for relative URLs; BasePath has no trailing slash.
	Host      string           `json:"host,omitempty"`
	BasePath  string           `json:"base_path,omitempty"`
	Variables []ServerVariable `json:"variables,omitempty"`
	// Level is root, path or operation.
	Level string `json:"level,omitempty"`
}

// ServerVariable is a server URL variable.
type ServerVariable struct {
	Name    string   `json:"name"`
	Default string   `json:"default"`
	Enum    []string `json:"enum,omitempty"`
}

// Object inference confidences.
const (
	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"
)

// ObjectType is a resource kind inferred from paths and schemas.
type ObjectType struct {
	// Kind is lowercase, singular snake_case (for example order_item).
	Kind string `json:"kind"`
	// IDParams are the endpoints and path parameters that address the object by ID.
	IDParams     []EndpointParamRef `json:"id_params,omitempty"`
	IDField      string             `json:"id_field,omitempty"`
	OwnerFields  []string           `json:"owner_fields,omitempty"`
	TenantFields []string           `json:"tenant_fields,omitempty"`
	ParentScopes []ParentScope      `json:"parent_scopes,omitempty"`
	// SchemaKeys are keys of CanonicalModel.Schemas bound to the kind.
	SchemaKeys []string `json:"schema_keys,omitempty"`
	// Confidence is high (path and schema), medium (path only) or low (schema only).
	Confidence string     `json:"confidence,omitempty"`
	Evidence   []Evidence `json:"evidence,omitempty"`
	// Origin is "heuristic".
	Origin string `json:"origin,omitempty"`
}

// EndpointParamRef names a parameter of an endpoint.
type EndpointParamRef struct {
	EndpointID string `json:"endpoint_id"`
	Param      string `json:"param"`
}

// ParentScope is an enclosing object addressed earlier in a nested path.
type ParentScope struct {
	Kind  string `json:"kind"`
	Param string `json:"param"`
}

// Evidence is a rule that contributed to an inference and where it applied.
type Evidence struct {
	Rule     string `json:"rule"`
	Location string `json:"location"`
}

// Warning is a non-fatal normalization problem.
type Warning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	// Location is a JSON Pointer prefixed with "#", or empty.
	Location string `json:"location,omitempty"`
}
