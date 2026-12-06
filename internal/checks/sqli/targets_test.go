package sqli_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"go.yaml.in/yaml/v3"

	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/normalize"
	"github.com/sudabon/whiteknight/internal/static"
	"github.com/sudabon/whiteknight/internal/static/statictest"
	"github.com/sudabon/whiteknight/internal/tools/semgrep"
)

var targetsRoot = filepath.Join("..", "..", "..", "testdata", "targets")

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
		File   string `yaml:"file"`
		Line   int    `yaml:"line"`
		Anchor string `yaml:"anchor"`
	} `yaml:"sink"`
}

func loadManifest(t *testing.T) *targetManifest {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(targetsRoot, "manifest.yaml")) // #nosec G304 -- Fixed path under repository testdata.
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var m targetManifest
	if err := yaml.Unmarshal(data, &m); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	if m.Version != 1 {
		t.Fatalf("manifest version = %d, want 1", m.Version)
	}
	if len(m.Targets) != 10 {
		t.Fatalf("manifest has %d targets, want 10", len(m.Targets))
	}
	return &m
}

func (e targetEntry) sqliExpected() *targetExpected {
	for i := range e.Expected {
		if e.Expected[i].Class == string(model.ClassInjection) {
			return &e.Expected[i]
		}
	}
	return nil
}

func analyzeTarget(t *testing.T, target targetEntry) *static.Results {
	t.Helper()
	bin := statictest.RequireSemgrep(t)
	doc, err := os.ReadFile(filepath.Join(targetsRoot, target.OpenAPI)) // #nosec G304 -- Fixed path under repository testdata.
	if err != nil {
		t.Fatalf("read openapi: %v", err)
	}
	base, err := (&normalize.Normalizer{}).Normalize(t.Context(), uuid.NewString(), doc)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	chk := mustNewCheck(t, config.DefaultSQLi())
	compiled, err := static.CompileBuiltinAndProviders([]static.ProviderRules{
		{Class: model.ClassInjection, Files: chk.StaticRules()},
	})
	if err != nil {
		t.Fatalf("CompileBuiltinAndProviders: %v", err)
	}
	cfg := config.DefaultStaticAnalysis()
	cfg.SemgrepPath = bin
	analyzer := static.NewAnalyzer(cfg, semgrep.NewRunner(cfg, semgrep.NoopAuditor{}), compiled)
	res, err := analyzer.Analyze(t.Context(), uuid.New(), filepath.Join(targetsRoot, target.Dir), base)
	if err != nil {
		t.Fatalf("static.Analyze(%s): %v", target.ID, err)
	}
	return res
}

func sqliFlows(flows []model.DataFlow) []model.DataFlow {
	var out []model.DataFlow
	for _, df := range flows {
		if df.Class == model.ClassInjection {
			out = append(out, df)
		}
	}
	return out
}

func readSourceLine(t *testing.T, targetDir, relFile string, line int) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(targetsRoot, targetDir, relFile)) // #nosec G304 -- Fixed path under repository testdata.
	if err != nil {
		t.Fatalf("read source %s/%s: %v", targetDir, relFile, err)
	}
	lines := strings.Split(string(data), "\n")
	if line < 1 || line > len(lines) {
		t.Fatalf("line %d out of range for %s/%s (%d lines)", line, targetDir, relFile, len(lines))
	}
	return lines[line-1]
}

func TestRulesMatchManifest(t *testing.T) {
	manifest := loadManifest(t)
	chk := mustNewCheck(t, config.DefaultSQLi())
	rules := chk.StaticRules()

	for _, target := range manifest.Targets {
		t.Run(target.ID, func(t *testing.T) {
			exp := target.sqliExpected()
			if exp == nil {
				t.Fatalf("manifest has no injection_sqli expectation for %s", target.ID)
			}

			// Run via statictest.Run with the normalized model so route attribution
			// and source classification run identically to production.
			doc, err := os.ReadFile(filepath.Join(targetsRoot, target.OpenAPI)) // #nosec G304 -- Fixed path under repository testdata.
			if err != nil {
				t.Fatalf("read openapi: %v", err)
			}
			base, err := (&normalize.Normalizer{}).Normalize(t.Context(), uuid.NewString(), doc)
			if err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			flows := sqliFlows(statictest.Run(t, rules, filepath.Join(targetsRoot, target.Dir), base))

			if target.Variant == "fixed" {
				if len(flows) != 0 {
					t.Errorf("fixed variant %s: got %d injection_sqli flows, want 0: %+v", target.ID, len(flows), flows)
				}
				return
			}

			if exp.Sink == nil {
				t.Fatalf("vulnerable variant %s missing sink in manifest", target.ID)
			}
			if len(flows) != 1 {
				t.Fatalf("vulnerable variant %s: got %d injection_sqli flows, want 1: %+v", target.ID, len(flows), flows)
			}
			df := flows[0]
			wantPos := fmt.Sprintf("%s:%d", exp.Sink.File, exp.Sink.Line)
			gotPos := fmt.Sprintf("%s:%d", df.Sink.File, df.Sink.Line)
			if gotPos != wantPos {
				t.Errorf("variant %s: sink = %s, want %s", target.ID, gotPos, wantPos)
			}
			if exp.Sink.Anchor != "" {
				lineText := readSourceLine(t, target.Dir, df.Sink.File, df.Sink.Line)
				if !strings.Contains(lineText, exp.Sink.Anchor) {
					t.Errorf("variant %s: line %d (%q) does not contain anchor %q", target.ID, df.Sink.Line, lineText, exp.Sink.Anchor)
				}
			}
			wantEndpoint := exp.Method + " " + exp.Path
			if df.EndpointID != wantEndpoint {
				t.Errorf("variant %s: EndpointID = %q, want %q", target.ID, df.EndpointID, wantEndpoint)
			}

			// Verify no findings were emitted for auth loading or order fetch.
			for _, f := range flows {
				if f.EndpointID == "GET /orders/{id}" || f.EndpointID == "" {
					t.Errorf("variant %s: unexpected finding outside product search: %+v", target.ID, f)
				}
			}
		})
	}
}
