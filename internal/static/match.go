package static

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sudabon/whiteknight/internal/model"
)

var (
	// Express-style :name or :name(regex) — rejects trailing ?, +, * quantifiers.
	colonParamRe = regexp.MustCompile(`^:([A-Za-z_][A-Za-z0-9_]*)(\((?:[^()]*)\))?([?+*])?`)
	// Brace-style {name}, {name...}, {name:conv}
	braceParamRe = regexp.MustCompile(`^\{([A-Za-z_][A-Za-z0-9_]*)(?:\.\.\.|:[^}]*)?\}`)
	// Angle-style <name> or <conv:name>
	angleParamRe = regexp.MustCompile(`^<(?:[A-Za-z_][A-Za-z0-9_]*:)?([A-Za-z_][A-Za-z0-9_]*)>`)
)

// NormalizePath normalizes framework route paths and OpenAPI path templates into
// a parameter-name-independent canonical form where every parameter placeholder
// becomes "{}". It returns the normalized path and the ordered list of parameter names.
// Wildcards (*), Express optional params (:id?), and unattached regex patterns return an error.
func NormalizePath(raw string) (string, []string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil, errors.New("empty path")
	}
	if strings.Contains(s, "*") {
		return "", nil, errors.New("wildcard '*' is unsupported")
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	// Strip query string if accidentally present? No, routes shouldn't have '?' unless optional/regex.
	if s != "/" {
		s = strings.TrimRight(s, "/")
		if s == "" {
			s = "/"
		}
	}
	if s == "/" {
		return "/", nil, nil
	}

	rawSegs := strings.Split(s[1:], "/")
	normSegs := make([]string, 0, len(rawSegs))
	var params []string

	for _, seg := range rawSegs {
		if seg == "" {
			continue
		}
		normSeg, segParams, err := normalizeSegment(seg)
		if err != nil {
			return "", nil, err
		}
		normSegs = append(normSegs, normSeg)
		params = append(params, segParams...)
	}
	if len(normSegs) == 0 {
		return "/", params, nil
	}
	return "/" + strings.Join(normSegs, "/"), params, nil
}

func normalizeSegment(seg string) (string, []string, error) {
	var out strings.Builder
	var params []string
	i := 0
	for i < len(seg) {
		rest := seg[i:]
		switch seg[i] {
		case ':':
			m := colonParamRe.FindStringSubmatch(rest)
			if m == nil {
				// Treat bare colon without identifier as literal (e.g. Google API custom method /orders:cancel).
				out.WriteByte(':')
				i++
				continue
			}
			if m[3] != "" {
				return "", nil, fmt.Errorf("quantifier %q on parameter :%s is unsupported", m[3], m[1])
			}
			params = append(params, m[1])
			out.WriteString("{}")
			i += len(m[0])
		case '{':
			m := braceParamRe.FindStringSubmatch(rest)
			if m == nil {
				return "", nil, fmt.Errorf("malformed brace parameter in segment %q", seg)
			}
			params = append(params, m[1])
			out.WriteString("{}")
			i += len(m[0])
		case '<':
			m := angleParamRe.FindStringSubmatch(rest)
			if m == nil {
				return "", nil, fmt.Errorf("malformed angle parameter in segment %q", seg)
			}
			params = append(params, m[1])
			out.WriteString("{}")
			i += len(m[0])
		case '?', '+', '(', ')', '[', ']', '^', '$', '|':
			return "", nil, fmt.Errorf("regex character %q in route segment %q is unsupported", seg[i], seg)
		default:
			out.WriteByte(seg[i])
			i++
		}
	}
	return out.String(), params, nil
}

type epPathForm struct {
	endpointIdx int
	endpointID  string
	method      string
	normPath    string
	params      []string
}

// MatchEndpoints matches extracted routes against OpenAPI endpoints in m according
// to D6:
//  1. Exact method + exact normalized path (with or without server base path)
//  2. Wildcard method (*) + exact normalized path
//  3. Segment-boundary suffix match that is unique from the route's perspective
//
// Ambiguous ties at the winning priority leave the endpoint unmapped and emit
// ambiguous_route. Unmapped endpoints emit endpoint_without_handler; unmapped
// routes emit route_not_in_openapi. Never adds endpoints to m.
func MatchEndpoints(m *model.CanonicalModel, routes []Route) ([]Route, []Warning) {
	outRoutes := slices.Clone(routes)
	if outRoutes == nil {
		outRoutes = []Route{}
	}
	var warnings []Warning

	if m == nil || len(m.Endpoints) == 0 {
		for _, r := range outRoutes {
			warnings = append(warnings, Warning{
				Code:    WarnRouteNotInOpenAPI,
				Message: fmt.Sprintf("route %s %s has no matching OpenAPI endpoint", r.Method, r.RawPath),
				File:    r.RegFile,
				Line:    r.RegLine,
			})
		}
		sortWarnings(warnings)
		return outRoutes, warnings
	}

	// Build normalized path forms for every endpoint (raw path + each effective server basePath).
	epForms := make([][]epPathForm, len(m.Endpoints))
	for i, ep := range m.Endpoints {
		epForms[i] = buildEndpointPathForms(i, ep, m.Servers)
	}

	// Pre-extract route param names.
	routeParams := make([][]string, len(outRoutes))
	for i, r := range outRoutes {
		norm, params, err := NormalizePath(r.RawPath)
		if err == nil {
			outRoutes[i].NormalizedPath = norm
			routeParams[i] = params
		}
	}

	// Determine unique suffix match per route (only for routes that have no exact match to any endpoint).
	routeHasExact := make([]bool, len(outRoutes))
	for ri, r := range outRoutes {
		for ei := range m.Endpoints {
			if !methodMatches(r.Method, m.Endpoints[ei].Method) {
				continue
			}
			for _, f := range epForms[ei] {
				if f.normPath == r.NormalizedPath {
					routeHasExact[ri] = true
					break
				}
			}
			if routeHasExact[ri] {
				break
			}
		}
	}

	// For routes without exact match, compute their unique suffix target endpoint (if any).
	type suffixTarget struct {
		endpointIdx int
		form        epPathForm
	}
	uniqueSuffix := make(map[int]suffixTarget)
	for ri, r := range outRoutes {
		if routeHasExact[ri] || r.NormalizedPath == "" || r.NormalizedPath == "/" {
			continue
		}
		var exactMethodTargets []suffixTarget
		var wildcardMethodTargets []suffixTarget
		for ei, ep := range m.Endpoints {
			if !methodMatches(r.Method, ep.Method) {
				continue
			}
			var matchedForm *epPathForm
			for fi := range epForms[ei] {
				if isSegmentSuffix(epForms[ei][fi].normPath, r.NormalizedPath) {
					matchedForm = &epForms[ei][fi]
					break
				}
			}
			if matchedForm == nil {
				continue
			}
			t := suffixTarget{endpointIdx: ei, form: *matchedForm}
			if r.Method == ep.Method {
				exactMethodTargets = append(exactMethodTargets, t)
			} else {
				wildcardMethodTargets = append(wildcardMethodTargets, t)
			}
		}
		if len(exactMethodTargets) == 1 {
			uniqueSuffix[ri] = exactMethodTargets[0]
		} else if len(exactMethodTargets) == 0 && len(wildcardMethodTargets) == 1 {
			uniqueSuffix[ri] = wildcardMethodTargets[0]
		}
	}

	type candidateMatch struct {
		routeIdx  int
		matchKind string
		form      epPathForm
	}

	routeMatched := make([]bool, len(outRoutes))
	epMatched := make([]bool, len(m.Endpoints))
	epAmbiguous := make([]bool, len(m.Endpoints))

	for ei, ep := range m.Endpoints {
		var exactSpecific []candidateMatch
		var exactWildcard []candidateMatch
		var suffixSpecific []candidateMatch
		var suffixWildcard []candidateMatch

		for ri, r := range outRoutes {
			if !methodMatches(r.Method, ep.Method) {
				continue
			}
			var exactForm *epPathForm
			for fi := range epForms[ei] {
				if epForms[ei][fi].normPath == r.NormalizedPath {
					exactForm = &epForms[ei][fi]
					break
				}
			}
			if exactForm != nil {
				cm := candidateMatch{routeIdx: ri, matchKind: MatchKindExact, form: *exactForm}
				if r.Method == ep.Method {
					exactSpecific = append(exactSpecific, cm)
				} else {
					exactWildcard = append(exactWildcard, cm)
				}
				continue
			}
			if st, ok := uniqueSuffix[ri]; ok && st.endpointIdx == ei {
				cm := candidateMatch{routeIdx: ri, matchKind: MatchKindSuffix, form: st.form}
				if r.Method == ep.Method {
					suffixSpecific = append(suffixSpecific, cm)
				} else {
					suffixWildcard = append(suffixWildcard, cm)
				}
			}
		}

		var winners []candidateMatch
		switch {
		case len(exactSpecific) > 0:
			winners = exactSpecific
		case len(exactWildcard) > 0:
			winners = exactWildcard
		case len(suffixSpecific) > 0:
			winners = suffixSpecific
		case len(suffixWildcard) > 0:
			winners = suffixWildcard
		}

		if len(winners) == 0 {
			continue
		}
		if len(winners) > 1 {
			epAmbiguous[ei] = true
			locs := make([]string, 0, len(winners))
			for _, w := range winners {
				r := outRoutes[w.routeIdx]
				routeMatched[w.routeIdx] = true
				locs = append(locs, fmt.Sprintf("%s:%d", r.RegFile, r.RegLine))
			}
			slices.Sort(locs)
			warnings = append(warnings, Warning{
				Code:       WarnAmbiguousRoute,
				Message:    fmt.Sprintf("multiple routes match endpoint %s: %s", ep.ID, strings.Join(locs, ", ")),
				EndpointID: ep.ID,
				Detail: map[string]any{
					"routes": locs,
				},
			})
			continue
		}

		w := winners[0]
		epMatched[ei] = true
		routeMatched[w.routeIdx] = true
		pmap := buildParamMap(routeParams[w.routeIdx], w.form.params)
		if outRoutes[w.routeIdx].EndpointID == "" {
			outRoutes[w.routeIdx].EndpointID = ep.ID
			outRoutes[w.routeIdx].MatchKind = w.matchKind
			outRoutes[w.routeIdx].ParamMap = pmap
		} else {
			// A wildcard route (`app.all`) can match multiple endpoints (e.g. DELETE + POST).
			// Clone a route entry for the additional endpoint mapping so both are recorded.
			cloned := outRoutes[w.routeIdx]
			cloned.EndpointID = ep.ID
			cloned.MatchKind = w.matchKind
			cloned.ParamMap = pmap
			outRoutes = append(outRoutes, cloned)
			routeMatched = append(routeMatched, true)
		}
	}

	// Emit endpoint_without_handler for unmapped, non-ambiguous endpoints.
	for ei, ep := range m.Endpoints {
		if !epMatched[ei] && !epAmbiguous[ei] {
			warnings = append(warnings, Warning{
				Code:       WarnEndpointWithoutHandler,
				Message:    fmt.Sprintf("OpenAPI endpoint %s has no matching source route", ep.ID),
				EndpointID: ep.ID,
			})
		}
	}

	// Emit route_not_in_openapi for unmapped routes.
	for ri, r := range outRoutes {
		if !routeMatched[ri] {
			warnings = append(warnings, Warning{
				Code:    WarnRouteNotInOpenAPI,
				Message: fmt.Sprintf("source route %s %s does not match any OpenAPI endpoint", r.Method, r.RawPath),
				File:    r.RegFile,
				Line:    r.RegLine,
			})
		}
	}

	sortRoutes(outRoutes)
	sortWarnings(warnings)
	return outRoutes, warnings
}

// ResolveHandlers resolves each route's handler function definition position
// (same file -> same directory -> whole tree), sets Endpoint.Handler on matched
// endpoints in m, and emits handler_unresolved warnings when fallback to the
// route registration line is needed.
func ResolveHandlers(m *model.CanonicalModel, routes []Route, funcDefs []FuncDef) ([]Route, []Warning) {
	outRoutes := slices.Clone(routes)
	if outRoutes == nil {
		outRoutes = []Route{}
	}
	var warnings []Warning

	byName := make(map[string][]FuncDef)
	for _, fd := range funcDefs {
		byName[fd.Name] = append(byName[fd.Name], fd)
	}
	for k := range byName {
		slices.SortFunc(byName[k], func(a, b FuncDef) int {
			if c := cmp.Compare(a.File, b.File); c != 0 {
				return c
			}
			return cmp.Compare(a.StartLine, b.StartLine)
		})
	}

	for i := range outRoutes {
		r := &outRoutes[i]
		if r.HandlerFile != "" && r.HandlerLine > 0 {
			continue // already resolved (inline handler or Python decorated def)
		}

		lookupName := selectorTail(r.HandlerRef)
		cands := byName[lookupName]
		resolved, ok := pickUniqueFuncDef(r.RegFile, cands)
		if ok {
			r.HandlerFile = resolved.File
			r.HandlerLine = resolved.StartLine
			r.HandlerEndLine = resolved.EndLine
		} else {
			r.HandlerFile = r.RegFile
			r.HandlerLine = r.RegLine
			r.HandlerEndLine = r.RegLine
			warnings = append(warnings, Warning{
				Code:       WarnHandlerUnresolved,
				Message:    fmt.Sprintf("could not uniquely resolve handler %q; falling back to route registration at %s:%d", r.HandlerRef, r.RegFile, r.RegLine),
				File:       r.RegFile,
				Line:       r.RegLine,
				EndpointID: r.EndpointID,
			})
		}
	}

	// Set Endpoint.Handler on m for every matched endpoint.
	if m != nil {
		routeByEP := make(map[string]Route)
		for _, r := range outRoutes {
			if r.EndpointID != "" {
				routeByEP[r.EndpointID] = r
			}
		}
		for i := range m.Endpoints {
			ep := &m.Endpoints[i]
			if r, ok := routeByEP[ep.ID]; ok {
				ep.Handler = &model.SourceLocation{
					File: r.HandlerFile,
					Line: r.HandlerLine,
				}
			} else {
				ep.Handler = nil
			}
		}
	}

	sortRoutes(outRoutes)
	sortWarnings(warnings)
	return outRoutes, warnings
}

func pickUniqueFuncDef(regFile string, cands []FuncDef) (FuncDef, bool) {
	if len(cands) == 0 {
		return FuncDef{}, false
	}

	// 1. Same file.
	var sameFile []FuncDef
	for _, c := range cands {
		if c.File == regFile {
			sameFile = append(sameFile, c)
		}
	}
	if len(sameFile) == 1 {
		return sameFile[0], true
	}
	if len(sameFile) > 1 {
		return FuncDef{}, false
	}

	// 2. Same directory.
	regDir := path.Dir(regFile)
	var sameDir []FuncDef
	for _, c := range cands {
		if path.Dir(c.File) == regDir {
			sameDir = append(sameDir, c)
		}
	}
	if len(sameDir) == 1 {
		return sameDir[0], true
	}
	if len(sameDir) > 1 {
		return FuncDef{}, false
	}

	// 3. Whole source tree.
	if len(cands) == 1 {
		return cands[0], true
	}
	return FuncDef{}, false
}

func selectorTail(ref string) string {
	s := strings.TrimSpace(ref)
	if idx := strings.LastIndexByte(s, '.'); idx >= 0 {
		return s[idx+1:]
	}
	return s
}

func buildEndpointPathForms(idx int, ep model.Endpoint, rootServers []model.Server) []epPathForm {
	seen := make(map[string]bool)
	var forms []epPathForm

	add := func(raw string) {
		norm, params, err := NormalizePath(raw)
		if err != nil || seen[norm] {
			return
		}
		seen[norm] = true
		forms = append(forms, epPathForm{
			endpointIdx: idx,
			endpointID:  ep.ID,
			method:      ep.Method,
			normPath:    norm,
			params:      params,
		})
	}

	add(ep.PathTemplate)

	servers := ep.Servers
	if len(servers) == 0 {
		servers = rootServers
	}
	for _, srv := range servers {
		base := serverBasePath(srv)
		if base != "" && base != "/" {
			add(JoinRoutePath(base, ep.PathTemplate))
		}
	}
	return forms
}

func serverBasePath(srv model.Server) string {
	if srv.BasePath != "" {
		return srv.BasePath
	}
	raw := srv.ResolvedURL
	if raw == "" {
		raw = srv.URL
		for _, v := range srv.Variables {
			raw = strings.ReplaceAll(raw, "{"+v.Name+"}", v.Default)
		}
	}
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "/") {
		return strings.TrimRight(raw, "/")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.TrimRight(u.Path, "/")
}

func methodMatches(routeMethod, epMethod string) bool {
	return routeMethod == "*" || strings.EqualFold(routeMethod, epMethod)
}

func isSegmentSuffix(fullNorm, suffixNorm string) bool {
	if len(suffixNorm) >= len(fullNorm) {
		return false
	}
	if !strings.HasSuffix(fullNorm, suffixNorm) {
		return false
	}
	// suffixNorm starts with '/', so the character right at len(fullNorm)-len(suffixNorm) is already '/'.
	return strings.HasPrefix(suffixNorm, "/")
}

func buildParamMap(routeParams, epParams []string) map[string]string {
	if len(routeParams) == 0 || len(epParams) < len(routeParams) {
		return map[string]string{}
	}
	offset := len(epParams) - len(routeParams)
	pm := make(map[string]string, len(routeParams))
	for i, rp := range routeParams {
		pm[rp] = epParams[offset+i]
	}
	return pm
}
