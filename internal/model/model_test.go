package model

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestVulnClass(t *testing.T) {
	for _, tc := range []struct {
		class VulnClass
		wire  string
	}{
		{ClassBOLA, `"bola"`},
		{ClassInjection, `"injection_sqli"`},
		{"new_class42", `"new_class42"`},
	} {
		if !tc.class.Valid() {
			t.Errorf("%q should be valid", tc.class)
		}
		got, err := json.Marshal(tc.class)
		if err != nil || string(got) != tc.wire {
			t.Errorf("Marshal(%q) = %s, %v, want %s", tc.class, got, err, tc.wire)
		}
	}
	for _, class := range []VulnClass{"", "SQLi", "bola-check", "0class", "bola\n"} {
		if class.Valid() {
			t.Errorf("%q should be invalid", class)
		}
	}
}

func TestSeverity(t *testing.T) {
	for _, tc := range []struct {
		severity Severity
		wire     string
	}{
		{SeverityInfo, `"info"`},
		{SeverityLow, `"low"`},
		{SeverityMedium, `"medium"`},
		{SeverityHigh, `"high"`},
		{SeverityCritical, `"critical"`},
	} {
		if !tc.severity.Valid() {
			t.Errorf("%q should be valid", tc.severity)
		}
		data, err := json.Marshal(tc.severity)
		if err != nil || string(data) != tc.wire {
			t.Errorf("Marshal(%q) = %s, %v, want %s", tc.severity, data, err, tc.wire)
		}
		var got Severity
		if err := json.Unmarshal([]byte(tc.wire), &got); err != nil || got != tc.severity {
			t.Errorf("Unmarshal(%s) = %q, %v, want %q", tc.wire, got, err, tc.severity)
		}
	}
	for _, invalid := range []Severity{"", "urgent"} {
		if invalid.Valid() {
			t.Errorf("%q should be invalid", invalid)
		}
		if _, err := json.Marshal(invalid); err == nil {
			t.Errorf("Marshal(%q) succeeded", invalid)
		}
	}
	for _, data := range []string{`""`, `"urgent"`, `null`, `1`} {
		severity := SeverityLow
		if err := json.Unmarshal([]byte(data), &severity); err == nil || severity != SeverityLow {
			t.Errorf("Unmarshal(%s) = %q, %v, want error and original severity", data, severity, err)
		}
	}
}

func TestSourceLocationValidate(t *testing.T) {
	for _, tc := range []struct {
		loc   SourceLocation
		valid bool
	}{
		{SourceLocation{File: "src/h.go", Line: 1}, true},
		{SourceLocation{File: "notes..go", Line: 2, EndLine: 4}, true},
		{SourceLocation{Line: 1}, false},
		{SourceLocation{File: "/etc/passwd", Line: 1}, false},
		{SourceLocation{File: "C:/absolute.go", Line: 1}, false},
		{SourceLocation{File: "../secret.go", Line: 1}, false},
		{SourceLocation{File: "a/../../b", Line: 1}, false},
		{SourceLocation{File: `src\h.go`, Line: 1}, false},
		{SourceLocation{File: "src/h.go", Line: 0}, false},
		{SourceLocation{File: "src/h.go", Line: 2, EndLine: 1}, false},
	} {
		if err := tc.loc.Validate(); (err == nil) != tc.valid {
			t.Errorf("Validate(%+v) = %v, want valid=%t", tc.loc, err, tc.valid)
		}
	}
}

func TestCanonicalModelEndpointByID(t *testing.T) {
	m := &CanonicalModel{Endpoints: []Endpoint{{ID: "GET /items"}, {ID: "POST /items"}}}
	got, ok := m.EndpointByID("POST /items")
	if !ok || got != &m.Endpoints[1] {
		t.Errorf("EndpointByID = %v, %t, want second endpoint", got, ok)
	}
	for _, m := range []*CanonicalModel{m, {}, nil} {
		if got, ok := m.EndpointByID("missing"); ok || got != nil {
			t.Errorf("EndpointByID(missing) = %v, %t, want nil, false", got, ok)
		}
	}
}

func TestResolveSchema(t *testing.T) {
	object := &Schema{Type: TypeObject}
	m := &CanonicalModel{Schemas: map[string]*Schema{
		"Category": {Type: TypeObject, Properties: []Property{{Name: "children", Schema: &Schema{Type: TypeArray, Items: &Schema{Ref: "Category"}}}}},
		"Alias":    {Ref: "Category"},
		"Self":     {Ref: "Self"},
		"A":        {Ref: "B"},
		"B":        {Ref: "A"},
		"Dangling": {Ref: "Missing"},
		"Nil":      nil,
	}}
	category := m.Schemas["Category"]
	for _, tc := range []struct {
		name string
		in   *Schema
		want *Schema
	}{
		{"nil", nil, nil},
		{"not a reference", object, object},
		{"named", &Schema{Ref: "Category"}, category},
		{"recursive items", category.Properties[0].Schema.Items, category},
		{"chain", &Schema{Ref: "Alias"}, category},
		{"self reference", &Schema{Ref: "Self"}, nil},
		{"mutual reference", &Schema{Ref: "A"}, nil},
		{"unresolved key", &Schema{Ref: "Missing"}, nil},
		{"dangling chain", &Schema{Ref: "Dangling"}, nil},
		{"nil entry", &Schema{Ref: "Nil"}, nil},
	} {
		if got := m.ResolveSchema(tc.in); got != tc.want {
			t.Errorf("%s: ResolveSchema = %+v, want %+v", tc.name, got, tc.want)
		}
	}
	var nilModel *CanonicalModel
	if got := nilModel.ResolveSchema(&Schema{Ref: "Category"}); got != nil {
		t.Errorf("nil model: ResolveSchema = %+v, want nil", got)
	}
	if got := nilModel.ResolveSchema(object); got != object {
		t.Errorf("nil model: ResolveSchema(non-ref) = %+v, want the schema", got)
	}
}

func TestAuthRequirementFlatten(t *testing.T) {
	r := AuthRequirement{Alternatives: [][]SchemeRequirement{
		{},
		{{Scheme: "oauth", Scopes: []string{"orders:write", "orders:read"}}, {Scheme: "apiKey"}},
		{{Scheme: "oauth", Scopes: []string{"orders:read"}}},
	}}
	if got, want := r.Schemes(), []string{"apiKey", "oauth"}; !slices.Equal(got, want) {
		t.Errorf("Schemes = %v, want %v", got, want)
	}
	if got, want := r.Scopes(), []string{"orders:read", "orders:write"}; !slices.Equal(got, want) {
		t.Errorf("Scopes = %v, want %v", got, want)
	}
}
