package static

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/sudabon/whiteknight/internal/tools/semgrep"
)

// FuncDef describes a function or method definition discovered in source code.
type FuncDef struct {
	File      string
	Name      string
	StartLine int
	EndLine   int
	Framework string
}

// PrefixDecl records a router/group/blueprint prefix variable binding in a file.
type PrefixDecl struct {
	File   string
	Scope  string
	Var    string
	Parent string
	Prefix string
	Valid  bool
	Line   int
}

// MountDecl records a router/blueprint mount (`app.use`, `include_router`, `register_blueprint`).
type MountDecl struct {
	File      string
	Scope     string
	Recv      string
	Router    string
	Prefix    string
	HasPrefix bool
	Valid     bool
	Line      int
}

// ExtractionResult holds extracted routes, function definitions, and warnings.
type ExtractionResult struct {
	Routes   []Route
	FuncDefs []FuncDef
	Warnings []Warning
}

// ExtractFromSemgrep converts builtin Semgrep matches into routes, function
// definitions, and unsupported_route_pattern / file_analysis_error warnings.
func ExtractFromSemgrep(srcRoot string, out *semgrep.Output) (*ExtractionResult, error) {
	cache := newFileCache(srcRoot)
	return extractFromSemgrepWithCache(srcRoot, out, cache)
}

func extractFromSemgrepWithCache(srcRoot string, out *semgrep.Output, cache *fileCache) (*ExtractionResult, error) {
	res := &ExtractionResult{
		Routes:   []Route{},
		FuncDefs: []FuncDef{},
		Warnings: []Warning{},
	}

	// Convert Semgrep per-file errors into file_analysis_error warnings.
	for _, se := range out.Errors {
		relFile := ""
		line := 0
		if se.Path != "" {
			if rel, err := RelativePath(srcRoot, se.Path); err == nil {
				relFile = rel
			}
		} else if len(se.Spans) > 0 && se.Spans[0].File != "" {
			if rel, err := RelativePath(srcRoot, se.Spans[0].File); err == nil {
				relFile = rel
			}
			line = se.Spans[0].Start.Line
		}
		res.Warnings = append(res.Warnings, Warning{
			Code:    WarnFileAnalysisError,
			Message: sanitizeErrorMessage(se.Message, srcRoot),
			File:    relFile,
			Line:    line,
			Detail: map[string]any{
				"error_type": se.TypeName(),
				"code":       se.Code,
			},
		})
	}

	type rawMatch struct {
		result    semgrep.Result
		relPath   string
		kind      string
		framework string
		method    string
	}

	var funcMatches []rawMatch
	var prefixMatches []rawMatch
	var mountMatches []rawMatch
	var routeMatches []rawMatch

	for _, r := range out.Results {
		wk := whiteknightMeta(r.Extra.Metadata)
		if wk == nil {
			continue
		}
		kind, _ := wk["kind"].(string)
		if kind == "" {
			continue
		}
		relPath, err := RelativePath(srcRoot, r.Path)
		if err != nil {
			continue
		}
		fw, _ := wk["framework"].(string)
		method, _ := wk["method"].(string)
		rm := rawMatch{
			result:    r,
			relPath:   relPath,
			kind:      kind,
			framework: fw,
			method:    method,
		}
		switch kind {
		case "funcdef":
			funcMatches = append(funcMatches, rm)
		case "prefix":
			prefixMatches = append(prefixMatches, rm)
		case "mount":
			mountMatches = append(mountMatches, rm)
		case "route", "route_chain":
			routeMatches = append(routeMatches, rm)
		}
	}

	// 1. Build FuncDefs.
	funcSeen := make(map[string]bool)
	for _, m := range funcMatches {
		nameMV, ok := m.result.Extra.Metavars["$NAME"]
		if !ok {
			continue
		}
		name, err := cache.Slice(m.relPath, nameMV.Start.Offset, nameMV.End.Offset)
		if err != nil {
			continue
		}
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		startLine := m.result.Start.Line
		endLine := m.result.End.Line
		if endLine < startLine {
			endLine = startLine
		}
		key := fmt.Sprintf("%s:%s:%d:%d", m.relPath, name, startLine, endLine)
		if funcSeen[key] {
			continue
		}
		funcSeen[key] = true
		res.FuncDefs = append(res.FuncDefs, FuncDef{
			File:      m.relPath,
			Name:      name,
			StartLine: startLine,
			EndLine:   endLine,
			Framework: m.framework,
		})
	}

	// Build file -> FuncDefs index for enclosing scope lookup.
	funcsByFile := make(map[string][]FuncDef)
	for _, fd := range res.FuncDefs {
		funcsByFile[fd.File] = append(funcsByFile[fd.File], fd)
	}
	scopeOf := func(relPath, framework string, line int) string {
		if framework == "fastapi" || framework == "flask" || framework == "python" || framework == "python_auto" {
			return "" // Python router/blueprint prefixes are module-scoped.
		}
		bestName := ""
		bestSpan := int(^uint(0) >> 1)
		for _, fd := range funcsByFile[relPath] {
			if fd.StartLine <= line && line <= fd.EndLine {
				span := fd.EndLine - fd.StartLine
				if span < bestSpan {
					bestSpan = span
					bestName = fmt.Sprintf("%s:%d", fd.Name, fd.StartLine)
				}
			}
		}
		return bestName
	}

	// 2. Build PrefixDecls.
	var prefixes []PrefixDecl
	for _, m := range prefixMatches {
		varMV, hasVar := m.result.Extra.Metavars["$VAR"]
		prefMV, hasPref := m.result.Extra.Metavars["$PREFIX"]
		if !hasVar || !hasPref {
			continue
		}
		varName, err := cache.Slice(m.relPath, varMV.Start.Offset, varMV.End.Offset)
		if err != nil {
			continue
		}
		rawPref, err := cache.Slice(m.relPath, prefMV.Start.Offset, prefMV.End.Offset)
		if err != nil {
			continue
		}
		parentName := ""
		if parentMV, ok := m.result.Extra.Metavars["$PARENT"]; ok {
			if p, err := cache.Slice(m.relPath, parentMV.Start.Offset, parentMV.End.Offset); err == nil {
				parentName = strings.TrimSpace(p)
			}
		}
		lang := frameworkLang(m.framework, m.relPath)
		decPref, valid := DecodeStringLiteral(lang, rawPref)
		prefixes = append(prefixes, PrefixDecl{
			File:   m.relPath,
			Scope:  scopeOf(m.relPath, m.framework, m.result.Start.Line),
			Var:    strings.TrimSpace(varName),
			Parent: parentName,
			Prefix: decPref,
			Valid:  valid,
			Line:   m.result.Start.Line,
		})
	}

	// 3. Build MountDecls.
	var mounts []MountDecl
	for _, m := range mountMatches {
		recvMV, hasRecv := m.result.Extra.Metavars["$RECV"]
		routerMV, hasRouter := m.result.Extra.Metavars["$ROUTER"]
		if !hasRecv || !hasRouter {
			continue
		}
		recvName, err := cache.Slice(m.relPath, recvMV.Start.Offset, recvMV.End.Offset)
		if err != nil {
			continue
		}
		routerName, err := cache.Slice(m.relPath, routerMV.Start.Offset, routerMV.End.Offset)
		if err != nil {
			continue
		}
		routerName = strings.TrimSpace(routerName)
		if !isSimpleIdentifier(routerName) {
			continue
		}
		decl := MountDecl{
			File:   m.relPath,
			Scope:  scopeOf(m.relPath, m.framework, m.result.Start.Line),
			Recv:   strings.TrimSpace(recvName),
			Router: routerName,
			Valid:  true,
			Line:   m.result.Start.Line,
		}
		if prefMV, ok := m.result.Extra.Metavars["$PREFIX"]; ok {
			rawPref, err := cache.Slice(m.relPath, prefMV.Start.Offset, prefMV.End.Offset)
			if err != nil {
				continue
			}
			lang := frameworkLang(m.framework, m.relPath)
			decPref, valid := DecodeStringLiteral(lang, rawPref)
			decl.HasPrefix = true
			decl.Prefix = decPref
			decl.Valid = valid
		}
		mounts = append(mounts, decl)
	}

	resolver := NewPrefixResolver(prefixes, mounts)

	// 4. Process route matches.
	// Track chained Express route ranges so we don't duplicate or mis-extract.
	routeSeen := make(map[string]bool)
	pyFrameworkCache := make(map[string]string)

	for _, m := range routeMatches {
		fw := m.framework
		if fw == "python_auto" {
			fw = detectPythonFramework(cache, m.relPath, pyFrameworkCache)
		}
		lang := frameworkLang(fw, m.relPath)
		regLine := m.result.Start.Line

		recvName := ""
		if recvMV, ok := m.result.Extra.Metavars["$RECV"]; ok {
			if s, err := cache.Slice(m.relPath, recvMV.Start.Offset, recvMV.End.Offset); err == nil {
				recvName = strings.TrimSpace(s)
			}
		}

		// Filter out Express false positives (e.g. non-router .get or chained .route().get caught by plain rule).
		if fw == "express" && m.kind == "route" && strings.Contains(recvName, ".route(") {
			continue
		}

		pathMV, hasPath := m.result.Extra.Metavars["$PATH"]
		if !hasPath {
			continue
		}
		rawPathExpr, err := cache.Slice(m.relPath, pathMV.Start.Offset, pathMV.End.Offset)
		if err != nil {
			continue
		}

		methods, methodOK := resolveRouteMethods(fw, m.kind, m.method, m.result, cache, m.relPath)
		if !methodOK {
			if m.kind == "route_chain" {
				// Non-HTTP method chained on .route(...) (e.g. .all handled above; ignore unknown non-HTTP methods).
				continue
			}
			res.Warnings = append(res.Warnings, Warning{
				Code:    WarnUnsupportedRoutePattern,
				Message: fmt.Sprintf("unsupported dynamic HTTP method in %s route", fw),
				File:    m.relPath,
				Line:    regLine,
			})
			continue
		}

		// Decode path string literal.
		decodedPath, ok := DecodeStringLiteral(lang, rawPathExpr)
		if !ok {
			res.Warnings = append(res.Warnings, Warning{
				Code:    WarnUnsupportedRoutePattern,
				Message: fmt.Sprintf("non-literal route path %q cannot be statically resolved", strings.TrimSpace(rawPathExpr)),
				File:    m.relPath,
				Line:    regLine,
			})
			continue
		}

		// Go net/http ServeMux pattern parsing.
		if fw == "net/http" {
			muxMethod, muxPath, valid, reason := ParseNetHTTPPattern(decodedPath)
			if !valid {
				res.Warnings = append(res.Warnings, Warning{
					Code:    WarnUnsupportedRoutePattern,
					Message: fmt.Sprintf("unsupported net/http route pattern %q: %s", decodedPath, reason),
					File:    m.relPath,
					Line:    regLine,
				})
				continue
			}
			methods = []string{muxMethod}
			decodedPath = muxPath
		}

		// Resolve receiver prefix chain (group / APIRouter / Blueprint / mount).
		scope := scopeOf(m.relPath, fw, regLine)
		prefix, prefixOK := resolver.Resolve(m.relPath, scope, recvName)
		if !prefixOK {
			res.Warnings = append(res.Warnings, Warning{
				Code:    WarnUnsupportedRoutePattern,
				Message: fmt.Sprintf("dynamic prefix for receiver %q cannot be statically resolved", recvName),
				File:    m.relPath,
				Line:    regLine,
			})
			continue
		}
		fullPath := JoinRoutePath(prefix, decodedPath)

		// Validate & normalize the combined path.
		normPath, _, normErr := NormalizePath(fullPath)
		if normErr != nil {
			res.Warnings = append(res.Warnings, Warning{
				Code:    WarnUnsupportedRoutePattern,
				Message: fmt.Sprintf("unsupported route pattern %q: %v", fullPath, normErr),
				File:    m.relPath,
				Line:    regLine,
			})
			continue
		}

		// Determine handler reference or inline/decorated handler location.
		handlerRef, handlerFile, handlerLine, handlerEndLine := extractHandlerInfo(fw, m.result, cache, m.relPath)

		for _, method := range methods {
			dedupKey := fmt.Sprintf("%s|%s|%d|%s|%s|%s", fw, m.relPath, regLine, method, fullPath, handlerRef)
			if routeSeen[dedupKey] {
				continue
			}
			routeSeen[dedupKey] = true
			res.Routes = append(res.Routes, Route{
				Framework:      fw,
				Method:         method,
				RawPath:        fullPath,
				NormalizedPath: normPath,
				RegFile:        m.relPath,
				RegLine:        regLine,
				HandlerRef:     handlerRef,
				HandlerFile:    handlerFile,
				HandlerLine:    handlerLine,
				HandlerEndLine: handlerEndLine,
			})
		}
	}

	sortRoutes(res.Routes)
	sortWarnings(res.Warnings)
	return res, nil
}

// PrefixResolver resolves same-file router/group prefixes and mounts with cycle detection.
type PrefixResolver struct {
	prefixes map[scopeVarKey]PrefixDecl
	mounts   map[scopeVarKey][]MountDecl
}

type scopeVarKey struct {
	file  string
	scope string
	name  string
}

// NewPrefixResolver constructs a PrefixResolver from extracted prefix and mount declarations.
func NewPrefixResolver(prefixes []PrefixDecl, mounts []MountDecl) *PrefixResolver {
	pm := make(map[scopeVarKey]PrefixDecl, len(prefixes))
	for _, p := range prefixes {
		k := scopeVarKey{file: p.File, scope: p.Scope, name: p.Var}
		pm[k] = p
	}
	mm := make(map[scopeVarKey][]MountDecl)
	for _, m := range mounts {
		k := scopeVarKey{file: m.File, scope: m.Scope, name: m.Router}
		mm[k] = append(mm[k], m)
	}
	return &PrefixResolver{prefixes: pm, mounts: mm}
}

// Resolve returns the statically concatenated prefix for varName in (file, scope).
// Returns ("", false) if any ancestor prefix or mount is non-literal (dynamic).
// Cycles are detected and broken deterministically without infinite recursion.
func (r *PrefixResolver) Resolve(file, scope, varName string) (string, bool) {
	if varName == "" {
		return "", true
	}
	var segments []string
	visited := make(map[string]bool)
	cur := varName
	for cur != "" {
		if visited[cur] {
			break
		}
		visited[cur] = true

		// Check direct prefix declaration in current scope (or module scope fallback).
		if p, ok := r.lookupPrefix(file, scope, cur); ok {
			if !p.Valid {
				return "", false
			}
			if p.Prefix != "" {
				segments = append(segments, p.Prefix)
			}
			if p.Parent != "" {
				cur = p.Parent
				continue
			}
			// No parent (e.g. FastAPI APIRouter or Flask Blueprint); check if mounted via include_router / register_blueprint.
			if m, hasMount := r.lookupMount(file, scope, cur); hasMount {
				if !m.Valid {
					return "", false
				}
				if m.HasPrefix && m.Prefix != "" {
					segments = append(segments, m.Prefix)
				}
				cur = m.Recv
				continue
			}
			break
		}

		// Not declared via Group/APIRouter/Blueprint; check if mounted via app.use / include_router / register_blueprint.
		if m, hasMount := r.lookupMount(file, scope, cur); hasMount {
			if !m.Valid {
				return "", false
			}
			if m.HasPrefix && m.Prefix != "" {
				segments = append(segments, m.Prefix)
			}
			cur = m.Recv
			continue
		}

		break
	}

	// Segments were collected inner-to-outer; reverse and join.
	slices.Reverse(segments)
	combined := ""
	for _, seg := range segments {
		combined = JoinRoutePath(combined, seg)
	}
	return combined, true
}

func (r *PrefixResolver) lookupPrefix(file, scope, name string) (PrefixDecl, bool) {
	if p, ok := r.prefixes[scopeVarKey{file: file, scope: scope, name: name}]; ok {
		return p, true
	}
	if scope != "" {
		if p, ok := r.prefixes[scopeVarKey{file: file, scope: "", name: name}]; ok {
			return p, true
		}
	}
	return PrefixDecl{}, false
}

func (r *PrefixResolver) lookupMount(file, scope, router string) (MountDecl, bool) {
	if ms := r.mounts[scopeVarKey{file: file, scope: scope, name: router}]; len(ms) == 1 {
		return ms[0], true
	}
	if scope != "" {
		if ms := r.mounts[scopeVarKey{file: file, scope: "", name: router}]; len(ms) == 1 {
			return ms[0], true
		}
	}
	return MountDecl{}, false
}

// JoinRoutePath joins a prefix and a route path cleanly with single slashes.
func JoinRoutePath(prefix, sub string) string {
	p := strings.TrimSpace(prefix)
	s := strings.TrimSpace(sub)
	if p == "" {
		return s
	}
	if s == "" {
		return p
	}
	p = strings.TrimRight(p, "/")
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	return p + s
}

// ParseNetHTTPPattern parses Go 1.22 net/http ServeMux patterns (`[METHOD ][HOST]/path`).
func ParseNetHTTPPattern(raw string) (method, routePath string, ok bool, reason string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", false, "empty pattern"
	}

	method = "*"
	rest := s
	if idx := strings.IndexAny(s, " \t"); idx > 0 {
		candidateMethod := s[:idx]
		after := strings.TrimLeft(s[idx:], " \t")
		if isHTTPMethod(candidateMethod) {
			method = candidateMethod
			rest = after
		} else {
			return "", "", false, fmt.Sprintf("invalid HTTP method %q", candidateMethod)
		}
	}

	if !strings.HasPrefix(rest, "/") {
		return "", "", false, "host-scoped pattern is unsupported"
	}

	exactEnd := false
	if strings.HasSuffix(rest, "/{$}") {
		exactEnd = true
		rest = strings.TrimSuffix(rest, "{$}")
	}

	// Subtree pattern: ends with '/' without '{$}' and contains no parameters.
	if !exactEnd && strings.HasSuffix(rest, "/") && !strings.Contains(rest, "{") {
		return "", "", false, "subtree pattern with trailing slash is unsupported"
	}

	return method, rest, true, ""
}

func resolveRouteMethods(fw, kind, metaMethod string, r semgrep.Result, cache *fileCache, relPath string) ([]string, bool) {
	if kind == "route_chain" {
		mv, ok := r.Extra.Metavars["$METHOD"]
		if !ok {
			return nil, false
		}
		raw, err := cache.Slice(relPath, mv.Start.Offset, mv.End.Offset)
		if err != nil {
			return nil, false
		}
		m := strings.ToLower(strings.TrimSpace(raw))
		if m == "all" {
			return []string{"*"}, true
		}
		upper := strings.ToUpper(m)
		if isHTTPMethod(upper) {
			return []string{upper}, true
		}
		return nil, false
	}

	if metaMethod != "" {
		return []string{metaMethod}, true
	}

	if fw == "net/http" {
		return []string{"*"}, true // refined by ParseNetHTTPPattern
	}

	if fw == "echo" {
		mv, ok := r.Extra.Metavars["$METHOD"]
		if !ok {
			return nil, false
		}
		raw, err := cache.Slice(relPath, mv.Start.Offset, mv.End.Offset)
		if err != nil {
			return nil, false
		}
		dec, ok := DecodeStringLiteral("go", raw)
		if !ok {
			// Handle http.MethodGet etc.
			if m, known := goHTTPMethodConst(strings.TrimSpace(raw)); known {
				return []string{m}, true
			}
			return nil, false
		}
		upper := strings.ToUpper(strings.TrimSpace(dec))
		if isHTTPMethod(upper) {
			return []string{upper}, true
		}
		return nil, false
	}

	if fw == "flask" || fw == "fastapi" {
		mv, ok := r.Extra.Metavars["$METHODS"]
		if !ok {
			return []string{"GET"}, true
		}
		raw, err := cache.Slice(relPath, mv.Start.Offset, mv.End.Offset)
		if err != nil {
			return nil, false
		}
		return DecodePythonMethodList(raw)
	}

	return nil, false
}

func goHTTPMethodConst(expr string) (string, bool) {
	switch expr {
	case "http.MethodGet":
		return "GET", true
	case "http.MethodHead":
		return "HEAD", true
	case "http.MethodPost":
		return "POST", true
	case "http.MethodPut":
		return "PUT", true
	case "http.MethodPatch":
		return "PATCH", true
	case "http.MethodDelete":
		return "DELETE", true
	case "http.MethodOptions":
		return "OPTIONS", true
	case "http.MethodTrace":
		return "TRACE", true
	default:
		return "", false
	}
}

func extractHandlerInfo(fw string, r semgrep.Result, cache *fileCache, relPath string) (ref, file string, startLine, endLine int) {
	mv, ok := r.Extra.Metavars["$HANDLER"]
	if !ok {
		return "", "", 0, 0
	}
	raw, err := cache.Slice(relPath, mv.Start.Offset, mv.End.Offset)
	if err != nil {
		return "", "", 0, 0
	}
	trimmed := strings.TrimSpace(raw)

	// Python decorated route: $HANDLER is the def name on the `def` line, and r.End.Line is the function's end.
	if fw == "fastapi" || fw == "flask" {
		end := r.End.Line
		if end < mv.Start.Line {
			end = mv.Start.Line
		}
		return trimmed, relPath, mv.Start.Line, end
	}

	// Go inline func literal: func(...) { ... }
	if (fw == "echo" || fw == "net/http") && strings.HasPrefix(trimmed, "func") && strings.Contains(trimmed, "{") {
		return "<inline>", relPath, mv.Start.Line, mv.End.Line
	}

	// JS/TS inline arrow or anonymous function.
	if fw == "express" && (strings.Contains(trimmed, "=>") || strings.HasPrefix(trimmed, "function") || strings.HasPrefix(trimmed, "async ")) {
		return "<inline>", relPath, mv.Start.Line, mv.End.Line
	}

	// Function reference (identifier or selector like a.getOrder, h.GetOrder, http.HandlerFunc(fn)).
	ref = unwrapHandlerRef(trimmed)
	return ref, "", 0, 0
}

var httpHandlerFuncWrapRe = regexp.MustCompile(`^http\.HandlerFunc\(\s*([a-zA-Z0-9_.]+)\s*\)$`)

func unwrapHandlerRef(raw string) string {
	if m := httpHandlerFuncWrapRe.FindStringSubmatch(raw); len(m) == 2 {
		return m[1]
	}
	return raw
}

var pyImportFastAPI = regexp.MustCompile(`(?m)^\s*(from\s+fastapi\b|import\s+fastapi\b)`)
var pyImportFlask = regexp.MustCompile(`(?m)^\s*(from\s+flask\b|import\s+flask\b)`)

func detectPythonFramework(cache *fileCache, relPath string, memo map[string]string) string {
	if fw, ok := memo[relPath]; ok {
		return fw
	}
	data, err := cache.ReadBytes(relPath)
	if err != nil {
		memo[relPath] = "fastapi"
		return "fastapi"
	}
	if pyImportFlask.Match(data) && !pyImportFastAPI.Match(data) {
		memo[relPath] = "flask"
		return "flask"
	}
	memo[relPath] = "fastapi"
	return "fastapi"
}

func frameworkLang(fw, relPath string) string {
	switch fw {
	case "go", "echo", "net/http":
		return "go"
	case "express":
		return "js"
	case "fastapi", "flask", "python", "python_auto":
		return "python"
	default:
		switch strings.ToLower(path.Ext(relPath)) {
		case ".go":
			return "go"
		case ".py":
			return "python"
		default:
			return "js"
		}
	}
}

var identPattern = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)

func isSimpleIdentifier(s string) bool {
	return identPattern.MatchString(s)
}

func whiteknightMeta(meta map[string]any) map[string]any {
	if meta == nil {
		return nil
	}
	wk, _ := meta["whiteknight"].(map[string]any)
	return wk
}

func sanitizeErrorMessage(msg, srcRoot string) string {
	if srcRoot != "" {
		msg = strings.ReplaceAll(msg, srcRoot, "<src>")
	}
	return strings.TrimSpace(msg)
}
