package intake

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckOpenAPI(t *testing.T) {
	for _, tc := range []struct{ name, data, format, version string }{
		{"YAML 3.0", `openapi: "3.0.3"`, "yaml", "3.0.3"},
		{"JSON 3.1", ` {"openapi":"3.1.0"}`, "json", "3.1.0"},
		{"BOM YAML", "\ufeffopenapi: 3.1\n", "yaml", "3.1"},
		{"BOM JSON", "\ufeff" + `{"openapi":"3.1.0"}`, "json", "3.1.0"},
		{"Swagger", `swagger: "2.0"`, "", ""},
		{"missing", `paths: {}`, "", ""},
		{"wrong version", `openapi: 4.0.0`, "", ""},
		{"nonmapping", `- openapi: 3.1.0`, "", ""},
		{"nonscalar", `openapi: [3.1.0]`, "", ""},
		{"nontext JSON", `{"openapi":3.1}`, "", ""},
		{"multiple YAML documents", "openapi: 3.1.0\n---\nopenapi: 3.0.3\n", "", ""},
		{"invalid YAML", `openapi: [`, "", ""},
		{"invalid UTF-8", "openapi: 3.0.3\ninfo: \xff", "", ""},
		{"invalid JSON", `{"openapi":"3.1.0"`, "", ""},
		{"JSON trailing value", `{"openapi":"3.1.0"} {}`, "", ""},
		{"JSON trailing malformed token", `{"openapi":"3.1.0"} [`, "", ""},
		{"aliased version", "other: &v 3.1.0\nopenapi: *v\n", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			format, version, err := checkOpenAPI(t.Context(), []byte(tc.data))
			if tc.format == "" {
				_ = assertCode(t, err, "openapi_invalid")
			} else if err != nil || format != tc.format || version != tc.version {
				t.Fatalf("got (%q, %q, %v), want (%q, %q)", format, version, err, tc.format, tc.version)
			}
		})
	}
	t.Run("aliases remain unexpanded", func(t *testing.T) {
		var doc strings.Builder
		doc.WriteString("openapi: 3.0.3\nbase: &a0 [text]\n")
		for i := 1; i <= 16; i++ {
			ref := fmt.Sprintf("*a%d", i-1)
			fmt.Fprintf(&doc, "items%d: &a%d [%s%s]\n", i, i, strings.Repeat(ref+", ", 8), ref)
		}
		start := time.Now()
		if format, version, err := checkOpenAPI(t.Context(), []byte(doc.String())); err != nil || format != "yaml" || version != "3.0.3" {
			t.Fatalf("alias document: %q, %q, %v", format, version, err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("alias document took %v", elapsed)
		}
	})
	t.Run("ref is inert", func(t *testing.T) {
		var received atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			received.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()
		doc := fmt.Sprintf("openapi: 3.0.3\npaths:\n  /demo:\n    $ref: %s/spec.yaml\n", server.URL)
		if _, _, err := checkOpenAPI(t.Context(), []byte(doc)); err != nil {
			t.Fatal(err)
		}
		if received.Load() != 0 {
			t.Fatalf("reference received %d requests", received.Load())
		}
	})
}
