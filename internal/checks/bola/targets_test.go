package bola_test

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/uuid"
	"go.yaml.in/yaml/v3"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/checks/bola"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/normalize"
	"github.com/sudabon/whiteknight/internal/static"
)

// targetsRoot holds the validation target apps and their answer manifest (#7).
var targetsRoot = filepath.Join("..", "..", "..", "testdata", "targets")

// targetManifest is the part of testdata/targets/manifest.yaml these tests use.
type targetManifest struct {
	Version int            `yaml:"version"`
	Users   []targetUser   `yaml:"users"`
	Targets []targetEntry  `yaml:"targets"`
	Network map[string]any `yaml:"network"`
}

type targetUser struct {
	Name   string  `yaml:"name"`
	Role   string  `yaml:"role"`
	Token  string  `yaml:"token"`
	Orders []int64 `yaml:"orders"`
}

type targetEntry struct {
	ID           string           `yaml:"id"`
	Lang         string           `yaml:"lang"`
	Variant      string           `yaml:"variant"`
	Runnable     bool             `yaml:"runnable"`
	Dir          string           `yaml:"dir"`
	LoopbackPort int              `yaml:"loopback_port"`
	OpenAPI      string           `yaml:"openapi"`
	Expected     []targetExpected `yaml:"expected"`
}

type targetExpected struct {
	Class   string `yaml:"class"`
	Method  string `yaml:"method"`
	Path    string `yaml:"path"`
	Param   string `yaml:"param"`
	Verdict string `yaml:"verdict"`
	Sink    *struct {
		File string `yaml:"file"`
		Line int    `yaml:"line"`
	} `yaml:"sink"`
}

// parseManifest decodes the manifest and accepts only schema version 1.
func parseManifest(data []byte) (*targetManifest, error) {
	var m targetManifest
	if err := yaml.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	if m.Version != 1 {
		return nil, fmt.Errorf("unsupported manifest version %d (want 1)", m.Version)
	}
	return &m, nil
}

func loadManifest(t *testing.T) *targetManifest {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(targetsRoot, "manifest.yaml")) // #nosec G304 -- Fixed path under the repository's testdata.
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	m, err := parseManifest(data)
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	if len(m.Targets) != 10 {
		t.Fatalf("manifest has %d targets, want 10", len(m.Targets))
	}
	return m
}

// bolaSinks returns the manifest's expected bola sinks of a target as "file:line".
func (e targetEntry) bolaSinks() []string {
	var out []string
	for _, exp := range e.Expected {
		if exp.Class == string(model.ClassBOLA) && exp.Sink != nil {
			out = append(out, fmt.Sprintf("%s:%d", exp.Sink.File, exp.Sink.Line))
		}
	}
	slices.Sort(out)
	return out
}

// analyzeTarget normalizes a target's OpenAPI document and runs the static
// analysis with the BOLA rules over its sources.
func analyzeTarget(t *testing.T, target targetEntry) *static.Results {
	t.Helper()
	doc, err := os.ReadFile(filepath.Join(targetsRoot, target.OpenAPI)) // #nosec G304 -- Fixed path under the repository's testdata.
	if err != nil {
		t.Fatalf("read openapi: %v", err)
	}
	base, err := (&normalize.Normalizer{}).Normalize(t.Context(), uuid.NewString(), doc)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	return analyze(t, filepath.Join(targetsRoot, target.Dir), base)
}

func TestParseManifestVersion(t *testing.T) {
	if _, err := parseManifest([]byte("version: 2\ntargets: []\n")); err == nil {
		t.Error("parseManifest accepted version 2")
	}
	if _, err := parseManifest([]byte("targets: []\n")); err == nil {
		t.Error("parseManifest accepted a manifest without a version")
	}
	if _, err := parseManifest([]byte("version: 1\ntargets: []\n")); err != nil {
		t.Errorf("parseManifest(version 1): %v", err)
	}
}

func TestRulesMatchTargetManifest(t *testing.T) {
	manifest := loadManifest(t)
	for _, target := range manifest.Targets {
		t.Run(target.ID, func(t *testing.T) {
			res := analyzeTarget(t, target)
			flows := bolaFlows(res)
			want := target.bolaSinks()
			if target.Variant == "vulnerable" && len(want) != 1 {
				t.Fatalf("manifest lists %d bola sinks for %s, want 1", len(want), target.ID)
			}
			if target.Variant == "fixed" && len(want) != 0 {
				t.Fatalf("manifest lists bola sinks for the fixed variant %s", target.ID)
			}
			if got := sinkSet(flows); !slices.Equal(got, want) {
				t.Errorf("variant %s: bola sinks (file:line) = %v, want %v", target.ID, got, want)
			}
			for _, df := range flows {
				if df.EndpointID != "GET /orders/{id}" {
					t.Errorf("variant %s: bola finding at %s:%d belongs to %q, want GET /orders/{id}",
						target.ID, df.Sink.File, df.Sink.Line, df.EndpointID)
				}
			}
		})
	}
}

func TestProposeOnTargets(t *testing.T) {
	manifest := loadManifest(t)
	for _, target := range manifest.Targets {
		t.Run(target.ID, func(t *testing.T) {
			res := analyzeTarget(t, target)
			cands, err := checks.RunPropose(t.Context(), bola.New(), res.Model)
			if err != nil {
				t.Fatalf("RunPropose: %v", err)
			}
			for _, c := range cands {
				if c.Endpoint.ID == "GET /products/search" {
					t.Errorf("variant %s: bola candidate for GET /products/search: %+v", target.ID, c)
				}
			}
			if target.Variant == "fixed" {
				if len(cands) != 0 {
					t.Errorf("variant %s: %d bola candidates, want 0: %+v", target.ID, len(cands), cands)
				}
				return
			}
			want := target.bolaSinks()
			if len(cands) != 1 {
				t.Fatalf("variant %s: %d bola candidates, want 1: %+v", target.ID, len(cands), cands)
			}
			c := cands[0]
			got := fmt.Sprintf("%s:%d", c.SourceRef.File, c.SourceRef.Line)
			if c.Endpoint.ID != "GET /orders/{id}" || c.Discriminator != "id" || len(want) != 1 || got != want[0] {
				t.Errorf("variant %s: candidate = %s %q at %s, want GET /orders/{id} \"id\" at %v",
					target.ID, c.Endpoint.ID, c.Discriminator, got, want)
			}
		})
	}
}
