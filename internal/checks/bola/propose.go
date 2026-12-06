package bola

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
)

// paramKey names a parameter of an endpoint.
type paramKey struct {
	endpointID string
	param      string
}

// objectIndex maps (endpoint ID, parameter name) to the object type that the
// parameter addresses by ID. When several types claim the same key, the first
// one in model order wins.
func objectIndex(m *model.CanonicalModel) map[paramKey]*model.ObjectType {
	index := make(map[paramKey]*model.ObjectType)
	if m == nil {
		return index
	}
	for i := range m.Objects {
		obj := &m.Objects[i]
		for _, ref := range obj.IDParams {
			key := paramKey{endpointID: ref.EndpointID, param: ref.Param}
			if _, exists := index[key]; !exists {
				index[key] = obj
			}
		}
	}
	return index
}

// siteKey identifies one candidate: the same endpoint, sink line and parameter.
type siteKey struct {
	endpointID string
	file       string
	line       int
	param      string
}

type site struct {
	obj     *model.ObjectType
	endLine int
	ruleIDs []string
}

// Propose turns bola DataFlows whose source is an object ID path parameter
// into candidates, one per endpoint, sink line and parameter.
func (Check) Propose(ctx context.Context, m *model.CanonicalModel) ([]checks.Candidate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, nil
	}
	index := objectIndex(m)
	sites := make(map[siteKey]*site)
	for _, df := range m.DataFlows {
		if df.Class != model.ClassBOLA || df.EndpointID == "" ||
			df.Source.Kind != model.SourceKindPath || df.Source.Name == "" {
			continue
		}
		obj, ok := index[paramKey{endpointID: df.EndpointID, param: df.Source.Name}]
		if !ok {
			continue
		}
		key := siteKey{endpointID: df.EndpointID, file: df.Sink.File, line: df.Sink.Line, param: df.Source.Name}
		s, exists := sites[key]
		if !exists {
			s = &site{obj: obj}
			sites[key] = s
		}
		s.endLine = max(s.endLine, df.Sink.EndLine)
		if df.RuleID != "" && !slices.Contains(s.ruleIDs, df.RuleID) {
			s.ruleIDs = append(s.ruleIDs, df.RuleID)
		}
	}

	keys := make([]siteKey, 0, len(sites))
	for key := range sites {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b siteKey) int {
		return cmp.Or(
			cmp.Compare(a.endpointID, b.endpointID),
			cmp.Compare(a.file, b.file),
			cmp.Compare(a.line, b.line),
			cmp.Compare(a.param, b.param),
		)
	})

	candidates := make([]checks.Candidate, 0, len(keys))
	for _, key := range keys {
		s := sites[key]
		slices.Sort(s.ruleIDs)
		ref := &model.SourceLocation{File: key.file, Line: key.line}
		if s.endLine > key.line {
			ref.EndLine = s.endLine
		}
		candidates = append(candidates, checks.Candidate{
			Class:         model.ClassBOLA,
			Endpoint:      model.EndpointRef{ID: key.endpointID},
			SourceRef:     ref,
			Rationale:     rationale(key, s),
			Tentative:     model.SeverityHigh,
			Discriminator: key.param,
			RuleIDs:       slices.Clone(s.ruleIDs),
		})
	}
	return candidates, nil
}

// rationale renders the fixed explanation of a candidate.
func rationale(key siteKey, s *site) string {
	var b strings.Builder
	fmt.Fprintf(&b, "パスパラメータ `%s`（オブジェクト種別 `%s` の ID）が `%s:%d` の DB 取得に渡っているが、同一ハンドラ内に所有者/テナント一致チェックが見当たらない。",
		key.param, s.obj.Kind, key.file, key.line)
	if len(s.ruleIDs) > 0 {
		fmt.Fprintf(&b, "根拠ルール: %s。", strings.Join(s.ruleIDs, ", "))
	}
	if len(s.obj.OwnerFields) > 0 {
		fmt.Fprintf(&b, "推定所有者項目: %s。", strings.Join(s.obj.OwnerFields, ", "))
	}
	if len(s.obj.TenantFields) > 0 {
		fmt.Fprintf(&b, "推定テナント項目: %s。", strings.Join(s.obj.TenantFields, ", "))
	}
	return strings.TrimSuffix(b.String(), "。")
}
