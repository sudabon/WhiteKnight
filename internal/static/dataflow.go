package static

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"

	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/tools/semgrep"
)

// BuildDataFlows converts Check-provided Semgrep rule findings into attributed
// model.DataFlow records and dataflow_unattributed warnings per D7.
func BuildDataFlows(srcRoot string, out *semgrep.Output, routes []Route) ([]model.DataFlow, []Warning) {
	return buildDataFlowsWithCache(srcRoot, out, routes, newFileCache(srcRoot))
}

func buildDataFlowsWithCache(srcRoot string, out *semgrep.Output, routes []Route, cache *fileCache) ([]model.DataFlow, []Warning) {
	flows := []model.DataFlow{}
	var warnings []Warning

	if out == nil {
		return flows, warnings
	}

	seenFlowID := make(map[string]bool)

	for _, r := range out.Results {
		wk := whiteknightMeta(r.Extra.Metadata)
		if wk == nil {
			continue
		}
		// Skip builtin extraction rules (they have kind set and no vulnerability class).
		if kind, _ := wk["kind"].(string); kind != "" {
			continue
		}
		classStr, _ := wk["class"].(string)
		if classStr == "" {
			continue
		}
		class := model.VulnClass(classStr)
		ruleID, _ := wk["rule_id"].(string)
		if ruleID == "" {
			ruleID = r.CheckID
		}
		sinkKind, _ := wk["sink_kind"].(string)

		sinkRel, err := RelativePath(srcRoot, r.Path)
		if err != nil {
			continue
		}
		sinkLoc := model.SourceLocation{
			File:    sinkRel,
			Line:    r.Start.Line,
			EndLine: max(r.End.Line, r.Start.Line),
		}

		// Extract raw source expression & location (from taint_source or $SOURCE metavar).
		rawSrcExpr, rawSrcLoc := extractSourceExpr(srcRoot, sinkRel, r, cache)

		// Find all mapped routes whose handler function span contains sinkLoc.
		owningRoutes := findOwningRoutes(routes, sinkRel, sinkLoc.Line)
		if len(owningRoutes) == 0 {
			srcKind, srcName := ClassifySource("", rawSrcExpr, nil)
			src := model.DataFlowSource{
				Kind:     srcKind,
				Name:     srcName,
				Location: rawSrcLoc,
			}
			id := dataFlowID(ruleID, sinkLoc, rawSrcLoc, "")
			if !seenFlowID[id] {
				seenFlowID[id] = true
				flows = append(flows, model.DataFlow{
					ID:         id,
					Class:      class,
					RuleID:     ruleID,
					EndpointID: "",
					Sink:       sinkLoc,
					SinkKind:   sinkKind,
					Source:     src,
				})
			}
			warnings = append(warnings, Warning{
				Code:    WarnDataFlowUnattributed,
				Message: fmt.Sprintf("hotspot %s (%s) at %s:%d is outside any mapped endpoint handler", ruleID, class, sinkRel, sinkLoc.Line),
				File:    sinkRel,
				Line:    sinkLoc.Line,
				Detail: map[string]any{
					"class":   string(class),
					"rule_id": ruleID,
				},
			})
			continue
		}

		for _, rt := range owningRoutes {
			pathParamSet := make(map[string]bool, len(rt.ParamMap))
			for srcParam := range rt.ParamMap {
				pathParamSet[srcParam] = true
			}
			srcKind, srcName := ClassifySource(rt.Framework, rawSrcExpr, pathParamSet)
			if srcKind == model.SourceKindPath && srcName != "" {
				if openAPIName, ok := rt.ParamMap[srcName]; ok && openAPIName != "" {
					srcName = openAPIName
				}
			}
			var locCopy *model.SourceLocation
			if rawSrcLoc != nil {
				c := *rawSrcLoc
				locCopy = &c
			}
			src := model.DataFlowSource{
				Kind:     srcKind,
				Name:     srcName,
				Location: locCopy,
			}
			id := dataFlowID(ruleID, sinkLoc, rawSrcLoc, rt.EndpointID)
			if seenFlowID[id] {
				continue
			}
			seenFlowID[id] = true
			flows = append(flows, model.DataFlow{
				ID:         id,
				Class:      class,
				RuleID:     ruleID,
				EndpointID: rt.EndpointID,
				Sink:       sinkLoc,
				SinkKind:   sinkKind,
				Source:     src,
			})
		}
	}

	sortDataFlows(flows)
	sortWarnings(warnings)
	return flows, warnings
}

func extractSourceExpr(srcRoot, sinkRel string, r semgrep.Result, cache *fileCache) (string, *model.SourceLocation) {
	// 1. Taint mode: inspect dataflow_trace.taint_source.
	if r.Extra.DataflowTrace != nil && r.Extra.DataflowTrace.TaintSource != nil {
		loc := r.Extra.DataflowTrace.TaintSource.DeepestLocation()
		if loc != nil && loc.Path != "" {
			if srcRel, err := RelativePath(srcRoot, loc.Path); err == nil {
				if expr, err := cache.Slice(srcRel, loc.Start.Offset, loc.End.Offset); err == nil {
					return expr, &model.SourceLocation{
						File:    srcRel,
						Line:    loc.Start.Line,
						EndLine: max(loc.End.Line, loc.Start.Line),
					}
				}
			}
		}
	}

	// 2. Search mode: inspect optional $SOURCE metavariable.
	if mv, ok := r.Extra.Metavars["$SOURCE"]; ok {
		if expr, err := cache.Slice(sinkRel, mv.Start.Offset, mv.End.Offset); err == nil {
			return expr, &model.SourceLocation{
				File:    sinkRel,
				Line:    mv.Start.Line,
				EndLine: max(mv.End.Line, mv.Start.Line),
			}
		}
	}

	return "", nil
}

func findOwningRoutes(routes []Route, sinkFile string, sinkLine int) []Route {
	var matched []Route
	seenEP := make(map[string]bool)
	for _, rt := range routes {
		if rt.EndpointID == "" || rt.HandlerFile != sinkFile {
			continue
		}
		endLine := rt.HandlerEndLine
		if endLine < rt.HandlerLine {
			endLine = rt.HandlerLine
		}
		if rt.HandlerLine <= sinkLine && sinkLine <= endLine {
			if !seenEP[rt.EndpointID] {
				seenEP[rt.EndpointID] = true
				matched = append(matched, rt)
			}
		}
	}
	return matched
}

func dataFlowID(ruleID string, sink model.SourceLocation, srcLoc *model.SourceLocation, endpointID string) string {
	srcFile := ""
	srcLine := 0
	if srcLoc != nil {
		srcFile = srcLoc.File
		srcLine = srcLoc.Line
	}
	var data []byte
	for _, field := range []string{
		ruleID,
		sink.File,
		strconv.Itoa(sink.Line),
		srcFile,
		strconv.Itoa(srcLine),
		endpointID,
	} {
		data = binary.BigEndian.AppendUint64(data, uint64(len(field)))
		data = append(data, field...)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8])
}

func sortDataFlows(flows []model.DataFlow) {
	slices.SortFunc(flows, func(a, b model.DataFlow) int {
		if c := cmp.Compare(a.EndpointID, b.EndpointID); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Class, b.Class); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Sink.File, b.Sink.File); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Sink.Line, b.Sink.Line); c != 0 {
			return c
		}
		if c := cmp.Compare(a.RuleID, b.RuleID); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
}
