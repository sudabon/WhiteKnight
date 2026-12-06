package bola_test

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/checks/bola"
	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/static"
	"github.com/sudabon/whiteknight/internal/static/statictest"
	"github.com/sudabon/whiteknight/internal/tools/semgrep"
)

// analyze runs the same isolated static analysis as statictest.Run with the
// BOLA rules, and returns the full results so tests can also inspect warnings.
func analyze(t *testing.T, srcDir string, base *model.CanonicalModel) *static.Results {
	t.Helper()
	bin := statictest.RequireSemgrep(t)
	compiled, err := static.CompileBuiltinAndProviders([]static.ProviderRules{{Class: model.ClassBOLA, Files: bola.New().StaticRules()}})
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}
	cfg := config.DefaultStaticAnalysis()
	cfg.SemgrepPath = bin
	analyzer := static.NewAnalyzer(cfg, semgrep.NewRunner(cfg, semgrep.NoopAuditor{}), compiled)
	res, err := analyzer.Analyze(t.Context(), uuid.New(), srcDir, base)
	if err != nil {
		t.Fatalf("static.Analyze(%s): %v", srcDir, err)
	}
	return res
}

// bolaFlows returns the bola DataFlows of a result.
func bolaFlows(res *static.Results) []model.DataFlow {
	var flows []model.DataFlow
	for _, df := range res.Model.DataFlows {
		if df.Class == model.ClassBOLA {
			flows = append(flows, df)
		}
	}
	return flows
}

// sinkSet returns the distinct "file:line" sink positions of flows, sorted.
func sinkSet(flows []model.DataFlow) []string {
	var out []string
	for _, df := range flows {
		out = append(out, fmt.Sprintf("%s:%d", df.Sink.File, df.Sink.Line))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// modelWithEndpoints builds a canonical model with GET endpoints for the given
// path templates, so that static analysis can attribute routes and classify
// path parameters.
func modelWithEndpoints(paths ...string) *model.CanonicalModel {
	m := &model.CanonicalModel{
		Endpoints:   []model.Endpoint{},
		AuthSchemes: []model.AuthScheme{},
		Objects:     []model.ObjectType{},
		DataFlows:   []model.DataFlow{},
		Servers:     []model.Server{},
		Schemas:     map[string]*model.Schema{},
		Warnings:    []model.Warning{},
	}
	slices.Sort(paths)
	for _, p := range paths {
		ep := model.Endpoint{ID: model.MethodGet + " " + p, Method: model.MethodGet, PathTemplate: p, Params: []model.Param{}}
		for seg := range strings.SplitSeq(p, "/") {
			if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
				ep.Params = append(ep.Params, model.Param{Name: seg[1 : len(seg)-1], In: model.ParamInPath, Type: model.TypeString, Required: true})
			}
		}
		m.Endpoints = append(m.Endpoints, ep)
	}
	return m
}

// analysisErrors returns the file_analysis_error warnings of a result.
func analysisErrors(res *static.Results) []static.Warning {
	var out []static.Warning
	for _, w := range res.Warnings {
		if w.Code == static.WarnFileAnalysisError {
			out = append(out, w)
		}
	}
	return out
}

func isJSFile(name string) bool {
	switch path.Ext(name) {
	case ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts":
		return true
	}
	return false
}
