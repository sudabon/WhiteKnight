package normalize

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"go.yaml.in/yaml/v3"

	"github.com/sudabon/whiteknight/internal/model"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

var fixtures = []string{"petstore-3.0.yaml", "petstore-3.1.json"}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name)) // #nosec G304 -- Fixture names are constants of this test.
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func normalizeBytes(t *testing.T, doc []byte) *model.CanonicalModel {
	t.Helper()
	m, err := (&Normalizer{}).Normalize(context.Background(), testProjectID, doc)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	return m
}

func marshalModel(t *testing.T, m *model.CanonicalModel) []byte {
	t.Helper()
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(data, '\n')
}

func TestGolden(t *testing.T) {
	for _, name := range fixtures {
		t.Run(name, func(t *testing.T) {
			got := marshalModel(t, normalizeBytes(t, readFixture(t, name)))
			golden := filepath.Join("testdata", name+".golden.json")
			if *update {
				if err := os.WriteFile(golden, got, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden) // #nosec G304 -- Golden files sit next to the constant fixtures.
			if err != nil {
				t.Fatalf("%v (run go test -run TestGolden -update to create it)", err)
			}
			if diff := cmp.Diff(string(want), string(got)); diff != "" {
				t.Errorf("model differs from %s (-want +got):\n%s", golden, diff)
			}
		})
	}
}

func TestDeterminism_Repeated(t *testing.T) {
	for _, name := range fixtures {
		doc := readFixture(t, name)
		first := marshalModel(t, normalizeBytes(t, doc))
		for range 3 {
			if again := marshalModel(t, normalizeBytes(t, doc)); !bytes.Equal(first, again) {
				t.Fatalf("%s: the serialization differs between runs", name)
			}
		}
	}
}

// reverseKeys re-emits a YAML document with the keys of every mapping in
// reverse order.
func reverseKeys(t *testing.T, doc []byte) []byte {
	t.Helper()
	var root yaml.Node
	if err := yaml.Unmarshal(doc, &root); err != nil {
		t.Fatal(err)
	}
	var visit func(n *yaml.Node)
	visit = func(n *yaml.Node) {
		if n.Kind == yaml.MappingNode {
			pairs := len(n.Content) / 2
			for i := range pairs / 2 {
				j := pairs - 1 - i
				n.Content[2*i], n.Content[2*j] = n.Content[2*j], n.Content[2*i]
				n.Content[2*i+1], n.Content[2*j+1] = n.Content[2*j+1], n.Content[2*i+1]
			}
		}
		for _, c := range n.Content {
			visit(c)
		}
	}
	visit(&root)
	out, err := yaml.Marshal(&root)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDeterminism_KeyOrder(t *testing.T) {
	for _, name := range fixtures {
		t.Run(name, func(t *testing.T) {
			doc := readFixture(t, name)
			reordered := reverseKeys(t, doc)
			if bytes.Equal(doc, reordered) {
				t.Fatal("the reordered document is identical")
			}
			a, b := normalizeBytes(t, doc), normalizeBytes(t, reordered)
			if a.SourceSHA256 == b.SourceSHA256 {
				t.Error("documents with different bytes have the same digest")
			}
			type orderView struct {
				Endpoints []string
				Params    [][]string
				Objects   []model.ObjectType
				Warnings  []model.Warning
			}
			view := func(m *model.CanonicalModel) orderView {
				v := orderView{Objects: m.Objects, Warnings: m.Warnings}
				for _, ep := range m.Endpoints {
					v.Endpoints = append(v.Endpoints, ep.ID)
					var ps []string
					for _, p := range ep.Params {
						ps = append(ps, p.In+":"+p.Name)
					}
					v.Params = append(v.Params, ps)
				}
				return v
			}
			if diff := cmp.Diff(view(a), view(b)); diff != "" {
				t.Errorf("order differs (-original +reordered):\n%s", diff)
			}
			// Everything but the digest matches.
			b.SourceSHA256 = a.SourceSHA256
			if diff := cmp.Diff(a, b); diff != "" {
				t.Errorf("models differ (-original +reordered):\n%s", diff)
			}
		})
	}
}

func TestDeterminism_Metadata(t *testing.T) {
	doc := readFixture(t, "petstore-3.0.yaml")
	m := normalizeBytes(t, doc)
	if m.SpecVersion != "3.0.3" || m.NormalizerVersion != Version || len(m.SourceSHA256) != 64 {
		t.Errorf("metadata = %q %q %q", m.SpecVersion, m.NormalizerVersion, m.SourceSHA256)
	}
	custom, err := (&Normalizer{Version: "9.9.9-test"}).Normalize(t.Context(), testProjectID, doc)
	if err != nil || custom.NormalizerVersion != "9.9.9-test" {
		t.Errorf("custom version = %v, %v", custom, err)
	}
	if !slices.IsSortedFunc(m.Warnings, func(a, b model.Warning) int {
		if a.Location != b.Location {
			return cmpString(a.Location, b.Location)
		}
		return cmpString(a.Code, b.Code)
	}) {
		t.Errorf("warnings are not ordered by location and code: %+v", m.Warnings)
	}
}

func cmpString(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func TestModel_JSONRoundTrip(t *testing.T) {
	m := normalizeBytes(t, readFixture(t, "petstore-3.0.yaml"))
	if m.DataFlows == nil || len(m.DataFlows) != 0 {
		t.Errorf("DataFlows = %#v, want empty", m.DataFlows)
	}
	for _, ep := range m.Endpoints {
		if ep.Handler != nil {
			t.Errorf("%s Handler = %+v, want unset", ep.ID, ep.Handler)
		}
	}
	ep := mustEndpoint(t, m, "GET /orders/{id}")
	ep.Handler = &model.SourceLocation{File: "internal/orders/handler.go", Line: 42}
	m.DataFlows = append(m.DataFlows, model.DataFlow{Class: model.ClassBOLA, EndpointID: ep.ID, Sink: *ep.Handler})

	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var restored model.CanonicalModel
	if err = json.Unmarshal(data, &restored); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(m, &restored); diff != "" {
		t.Errorf("restored model differs (-original +restored):\n%s", diff)
	}
	if got := mustEndpoint(t, &restored, "GET /orders/{id}").Handler; got == nil || got.File != "internal/orders/handler.go" || got.Line != 42 {
		t.Errorf("restored Handler = %+v", got)
	}

	// The 3.1 fixture and an LLM estimate survive the round trip as well.
	m31 := normalizeBytes(t, readFixture(t, "petstore-3.1.json"))
	mustEndpoint(t, m31, "GET /users/{userId}").AuthInferred = &model.InferredAuth{
		Status: model.AuthStatusRequired, Schemes: []string{"oidc"}, Roles: []string{"admin"}, Rationale: "admin only", Origin: model.AuthOriginLLM,
	}
	data, err = json.Marshal(m31)
	if err != nil {
		t.Fatal(err)
	}
	var restored31 model.CanonicalModel
	if err = json.Unmarshal(data, &restored31); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(m31, &restored31); diff != "" {
		t.Errorf("restored 3.1 model differs (-original +restored):\n%s", diff)
	}
}

func TestModel_NoModelOnFailure(t *testing.T) {
	m, err := (&Normalizer{}).Normalize(context.Background(), testProjectID, []byte(doc30("paths: {/a: {get: {parameters: [{name: q}]}}}\n")))
	if m != nil || !IsInputError(err) {
		t.Errorf("Normalize = %v, %v; want only an input error", m, err)
	}
}
