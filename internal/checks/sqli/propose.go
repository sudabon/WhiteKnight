package sqli

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
)

type siteKey struct {
	endpointID string
	file       string
	line       int
	paramIn    string
	paramName  string
}

func (k siteKey) discriminator() string {
	return k.paramIn + ":" + k.paramName
}

type site struct {
	endLine       int
	ruleIDs       []string
	sourceKind    string
	sourceName    string
	sourceLoc     *model.SourceLocation
	expanded      bool
	expandReasons []string
}

// Propose turns injection_sqli DataFlows attributed to an endpoint into
// per-(endpoint, sink, parameter) candidates.
func (*Check) Propose(ctx context.Context, m *model.CanonicalModel) ([]checks.Candidate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, nil
	}

	sites := make(map[siteKey]*site)
	for _, df := range m.DataFlows {
		if df.Class != model.ClassInjection || df.EndpointID == "" {
			continue
		}
		ep, ok := m.EndpointByID(df.EndpointID)
		if !ok {
			continue
		}

		matched, expandReason := resolveTargetParams(ep, df.Source)
		expanded := expandReason != ""
		for _, p := range matched {
			key := siteKey{
				endpointID: ep.ID,
				file:       df.Sink.File,
				line:       df.Sink.Line,
				paramIn:    p.In,
				paramName:  p.Name,
			}
			s, exists := sites[key]
			if !exists {
				s = &site{
					sourceKind: df.Source.Kind,
					sourceName: df.Source.Name,
					expanded:   expanded,
				}
				if df.Source.Location != nil {
					loc := *df.Source.Location
					s.sourceLoc = &loc
				}
				sites[key] = s
			} else if s.expanded && !expanded {
				// Prefer a direct match over an expanded unknown/mismatched flow at the same site.
				s.expanded = false
				s.sourceKind = df.Source.Kind
				s.sourceName = df.Source.Name
				if df.Source.Location != nil {
					loc := *df.Source.Location
					s.sourceLoc = &loc
				}
			}
			s.endLine = max(s.endLine, df.Sink.EndLine)
			if df.RuleID != "" && !slices.Contains(s.ruleIDs, df.RuleID) {
				s.ruleIDs = append(s.ruleIDs, df.RuleID)
			}
			if expanded && !slices.Contains(s.expandReasons, expandReason) {
				s.expandReasons = append(s.expandReasons, expandReason)
			}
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
			cmp.Compare(a.discriminator(), b.discriminator()),
		)
	})

	candidates := make([]checks.Candidate, 0, len(keys))
	for _, key := range keys {
		s := sites[key]
		slices.Sort(s.ruleIDs)
		slices.Sort(s.expandReasons)
		ref := &model.SourceLocation{File: key.file, Line: key.line}
		if s.endLine > key.line {
			ref.EndLine = s.endLine
		}
		candidates = append(candidates, checks.Candidate{
			Class:         model.ClassInjection,
			Endpoint:      model.EndpointRef{ID: key.endpointID},
			SourceRef:     ref,
			Rationale:     buildRationale(key, s),
			Tentative:     model.SeverityHigh,
			Discriminator: key.discriminator(),
			RuleIDs:       slices.Clone(s.ruleIDs),
		})
	}
	return candidates, nil
}

// resolveTargetParams matches a DataFlow's source against the endpoint's
// parameters. If the source is unknown or does not match any parameter of the
// endpoint, it expands to every path, query, header, and cookie parameter.
func resolveTargetParams(ep *model.Endpoint, src model.DataFlowSource) ([]model.Param, string) {
	if src.Kind != "" && src.Kind != model.SourceKindUnknown && src.Name != "" {
		for _, p := range ep.Params {
			if p.In == src.Kind && p.Name == src.Name {
				return []model.Param{p}, ""
			}
		}
		if src.Kind == model.SourceKindHeader {
			for _, p := range ep.Params {
				if p.In == model.ParamInHeader && strings.EqualFold(p.Name, src.Name) {
					return []model.Param{p}, ""
				}
			}
		}
	}

	var expanded []model.Param
	for _, p := range ep.Params {
		switch p.In {
		case model.ParamInPath, model.ParamInQuery, model.ParamInHeader, model.ParamInCookie:
			expanded = append(expanded, p)
		}
	}
	if src.Kind == "" || src.Kind == model.SourceKindUnknown {
		return expanded, "入力元を特定できなかったため（kind=unknown）エンドポイントの各パラメータへ展開した"
	}
	return expanded, fmt.Sprintf(
		"入力元（%s:%s）に一致するパラメータがエンドポイントに見つからず入力元を特定できなかったため各パラメータへ展開した",
		src.Kind, src.Name,
	)
}

func buildRationale(key siteKey, s *site) string {
	var b strings.Builder
	srcKind := s.sourceKind
	if srcKind == "" {
		srcKind = model.SourceKindUnknown
	}
	srcDesc := srcKind
	if s.sourceName != "" {
		srcDesc = fmt.Sprintf("%s:%s", srcKind, s.sourceName)
	}
	fmt.Fprintf(&b, "SQL 文字列組み立てシンク `%s:%d` にリクエスト由来の値（入力元: %s、対象パラメータ: %s）がプレースホルダなしで到達している。",
		key.file, key.line, srcDesc, key.discriminator())
	if s.sourceLoc != nil && s.sourceLoc.File != "" && s.sourceLoc.Line > 0 {
		fmt.Fprintf(&b, "入力元位置: %s:%d。", s.sourceLoc.File, s.sourceLoc.Line)
	}
	if len(s.ruleIDs) > 0 {
		fmt.Fprintf(&b, "根拠ルール: %s。", strings.Join(s.ruleIDs, ", "))
	}
	if s.expanded && len(s.expandReasons) > 0 {
		fmt.Fprintf(&b, "%s。", strings.Join(s.expandReasons, " / "))
	}
	return strings.TrimSuffix(b.String(), "。")
}
