package static

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/config"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/tools/semgrep"
)

// Analyzer executes isolated Semgrep static analysis and enriches a CanonicalModel
// with resolved Endpoint.Handler locations and hotspot DataFlows.
type Analyzer struct {
	cfg      config.StaticAnalysis
	runner   *semgrep.Runner
	compiled *CompiledRules
}

// NewAnalyzer creates an Analyzer from validated config, a Semgrep runner, and
// startup-validated compiled rules.
func NewAnalyzer(cfg config.StaticAnalysis, runner *semgrep.Runner, compiled *CompiledRules) *Analyzer {
	return &Analyzer{
		cfg:      cfg,
		runner:   runner,
		compiled: compiled,
	}
}

// CompiledRules returns the startup-validated compiled rule bundle.
func (a *Analyzer) CompiledRules() *CompiledRules {
	return a.compiled
}

// Analyze stages eligible source files, runs a single isolated Semgrep scan,
// extracts routes, matches OpenAPI endpoints, resolves handlers, and builds DataFlows.
// The input model is never mutated in place; a deep copy with Handler and DataFlows
// populated is returned inside Results.
func (a *Analyzer) Analyze(ctx context.Context, projectID uuid.UUID, srcRoot string, baseModel *model.CanonicalModel) (*Results, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	cloned, err := cloneCanonicalModel(baseModel)
	if err != nil {
		return nil, fmt.Errorf("clone canonical model: %w", err)
	}

	staged, err := StageSources(srcRoot, a.cfg.StaticMaxFileBytes)
	if err != nil {
		return nil, &semgrep.Error{
			Code:    semgrep.CodeAnalysisFailed,
			Message: "failed to stage project sources",
			Err:     err,
		}
	}
	defer func() { _ = staged.Cleanup() }()

	builtinPath, checksPath, err := a.compiled.WriteTo(staged.RulesDir)
	if err != nil {
		return nil, &semgrep.Error{
			Code:    semgrep.CodeAnalysisFailed,
			Message: "failed to write compiled rule files",
			Err:     err,
		}
	}

	scanRes, err := a.runner.Scan(ctx, semgrep.ScanRequest{
		ProjectID:        projectID,
		WorkDir:          staged.WorkDir,
		SourceDir:        staged.SourceDir,
		BuiltinRulesPath: builtinPath,
		CheckRulesPath:   checksPath,
		RulesDigest:      a.compiled.Digest,
	})
	if err != nil {
		return nil, err
	}

	cache := newFileCache(staged.SourceDir)

	extracted, err := extractFromSemgrepWithCache(staged.SourceDir, scanRes.Output, cache)
	if err != nil {
		return nil, &semgrep.Error{
			Code:    semgrep.CodeAnalysisFailed,
			Message: "failed to extract routes from semgrep output",
			Err:     err,
		}
	}

	matchedRoutes, matchWarnings := MatchEndpoints(cloned, extracted.Routes)
	resolvedRoutes, handlerWarnings := ResolveHandlers(cloned, matchedRoutes, extracted.FuncDefs)
	dataFlows, dfWarnings := buildDataFlowsWithCache(staged.SourceDir, scanRes.Output, resolvedRoutes, cache)

	cloned.DataFlows = dataFlows

	allWarnings := make([]Warning, 0, len(staged.Warnings)+len(extracted.Warnings)+len(matchWarnings)+len(handlerWarnings)+len(dfWarnings))
	allWarnings = append(allWarnings, staged.Warnings...)
	allWarnings = append(allWarnings, extracted.Warnings...)
	allWarnings = append(allWarnings, matchWarnings...)
	allWarnings = append(allWarnings, handlerWarnings...)
	allWarnings = append(allWarnings, dfWarnings...)
	sortWarnings(allWarnings)
	sortRoutes(resolvedRoutes)

	return &Results{
		Model: cloned,
		Run: AnalysisRun{
			ID:            uuid.New(),
			ProjectID:     projectID,
			ToolVersion:   scanRes.Version,
			RulesDigest:   a.compiled.Digest,
			ScannedFiles:  staged.ScannedCount,
			ExcludedFiles: staged.ExcludedCount,
			FindingsCount: len(dataFlows),
			Duration:      scanRes.Duration,
			Status:        RunStatusSucceeded,
		},
		Routes:   resolvedRoutes,
		Warnings: allWarnings,
	}, nil
}

func cloneCanonicalModel(m *model.CanonicalModel) (*model.CanonicalModel, error) {
	if m == nil {
		return &model.CanonicalModel{
			Endpoints:   []model.Endpoint{},
			AuthSchemes: []model.AuthScheme{},
			Objects:     []model.ObjectType{},
			DataFlows:   []model.DataFlow{},
			Servers:     []model.Server{},
			Schemas:     map[string]*model.Schema{},
			Warnings:    []model.Warning{},
		}, nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	var out model.CanonicalModel
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if out.Endpoints == nil {
		out.Endpoints = []model.Endpoint{}
	}
	if out.AuthSchemes == nil {
		out.AuthSchemes = []model.AuthScheme{}
	}
	if out.Objects == nil {
		out.Objects = []model.ObjectType{}
	}
	if out.DataFlows == nil {
		out.DataFlows = []model.DataFlow{}
	}
	if out.Servers == nil {
		out.Servers = []model.Server{}
	}
	if out.Schemas == nil {
		out.Schemas = map[string]*model.Schema{}
	}
	if out.Warnings == nil {
		out.Warnings = []model.Warning{}
	}
	return &out, nil
}
