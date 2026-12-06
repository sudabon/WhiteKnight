package normalize

import (
	"testing"
)

func TestVersion(t *testing.T) {
	const body = "info: {title: t, version: '1'}\n" + validPaths
	for _, tc := range []struct {
		name    string
		header  string
		version string // empty: rejected with openapi_unsupported_version
	}{
		{"3.0.0", "openapi: 3.0.0\n", "3.0.0"},
		{"3.0.3", "openapi: 3.0.3\n", "3.0.3"},
		{"3.0.4 quoted", "openapi: '3.0.4'\n", "3.0.4"},
		{"3.1.0", "openapi: 3.1.0\n", "3.1.0"},
		{"3.1.1", "openapi: 3.1.1\n", "3.1.1"},
		{"two-part 3.0", "openapi: 3.0\n", "3.0"},
		{"two-part 3.1", "openapi: '3.1'\n", "3.1"},
		{"pre-release", "openapi: 3.1.0-rc1\n", "3.1.0-rc1"},
		{"swagger 2.0", "swagger: '2.0'\n", ""},
		{"missing", "", ""},
		{"3.2.0", "openapi: 3.2.0\n", ""},
		{"3.10", "openapi: '3.10'\n", ""},
		{"3", "openapi: 3\n", ""},
		{"4.0.0", "openapi: 4.0.0\n", ""},
		{"2.0", "openapi: '2.0'\n", ""},
		{"null", "openapi: null\n", ""},
		{"mapping", "openapi: {v: 3.0.3}\n", ""},
		{"trailing text", "openapi: 3.0.3x\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := tc.header + body
			if tc.version == "" {
				e := mustFail(t, nil, doc, CodeUnsupportedVersion)
				if tc.name == "swagger 2.0" && e.Location != "#/swagger" {
					t.Errorf("location = %q", e.Location)
				}
				return
			}
			if m := mustNormalize(t, doc); m.SpecVersion != tc.version {
				t.Errorf("SpecVersion = %q, want %q", m.SpecVersion, tc.version)
			}
		})
	}
	// The JSON form records the version as written.
	m := mustNormalize(t, `{"openapi": "3.1.0", "info": {"title": "t", "version": "1"}, "paths": {"/a": {"get": {"responses": {"200": {"description": "ok"}}}}}}`)
	if m.SpecVersion != "3.1.0" {
		t.Errorf("SpecVersion = %q", m.SpecVersion)
	}
}
