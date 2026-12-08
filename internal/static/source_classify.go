package static

import (
	"regexp"
	"strings"

	"github.com/sudabon/whiteknight/internal/model"
)

var (
	// Go echo patterns.
	echoParamRe      = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_]*\.Param\(\s*("[^"]*"|` + "`[^`]*`" + `)\s*\)`)
	echoQueryParamRe = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_]*\.QueryParam\(\s*("[^"]*"|` + "`[^`]*`" + `)\s*\)`)
	echoFormValueRe  = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_]*\.FormValue\(\s*("[^"]*"|` + "`[^`]*`" + `)\s*\)`)
	echoBindRe       = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_]*\.Bind\(`)
	echoCookieRe     = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_]*\.Cookie\(\s*("[^"]*"|` + "`[^`]*`" + `)\s*\)`)
	goHeaderGetRe    = regexp.MustCompile(`\.Header\.Get\(\s*("[^"]*"|` + "`[^`]*`" + `)\s*\)`)

	// Go net/http patterns.
	netHTTPPathValueRe = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_]*\.PathValue\(\s*("[^"]*"|` + "`[^`]*`" + `)\s*\)`)
	netHTTPQueryGetRe  = regexp.MustCompile(`\.URL\.Query\(\)\.Get\(\s*("[^"]*"|` + "`[^`]*`" + `)\s*\)`)
	netHTTPCookieRe    = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_]*\.Cookie\(\s*("[^"]*"|` + "`[^`]*`" + `)\s*\)`)
	netHTTPFormValueRe = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_]*\.FormValue\(`)
	netHTTPBodyRe      = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_]*\.Body\b`)

	// Express JS/TS patterns.
	expressPropRe = regexp.MustCompile(`\b[A-Za-z_$][A-Za-z0-9_$]*\.(params|query|body|headers|cookies)(?:\.([A-Za-z_$][A-Za-z0-9_$-]*)|\[\s*(['"][^'"]+['"])\s*\])?`)
	expressGetRe  = regexp.MustCompile(`\b[A-Za-z_$][A-Za-z0-9_$]*\.(?:get|header)\(\s*(['"][^'"]+['"])\s*\)`)

	// FastAPI parameter signature patterns, e.g. `q: str = Query(...)` or `Query(...)`.
	fastAPIParamDefaultRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*(?:fastapi\.)?(Path|Query|Header|Cookie|Body)\(`)
	fastAPIDirectCallRe   = regexp.MustCompile(`\b(?:fastapi\.)?(Path|Query|Header|Cookie|Body)\(`)
	pyParamNameRe         = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)(?:\s*[:=].*)?$`)

	// Flask request patterns.
	flaskRequestAttrRe = regexp.MustCompile(`\brequest\.(args|form|json|headers|cookies)(?:\.get\(\s*(['"][^'"]+['"])|\[\s*(['"][^'"]+['"])\s*\])?`)
	flaskGetJSONRe     = regexp.MustCompile(`\brequest\.get_json\(`)
)

// ClassifySource classifies a source expression according to D7's per-framework table.
// Unknown or ambiguous expressions always return (model.SourceKindUnknown, "").
func ClassifySource(framework, expr string, pathParams map[string]bool) (kind, name string) {
	s := strings.TrimSpace(expr)
	if s == "" {
		return model.SourceKindUnknown, ""
	}

	switch framework {
	case "echo":
		return classifyEcho(s)
	case "net/http":
		return classifyNetHTTP(s)
	case "express":
		return classifyExpress(s)
	case "fastapi":
		return classifyFastAPI(s, pathParams)
	case "flask":
		return classifyFlask(s, pathParams)
	default:
		// Best-effort fallback across known explicit accessors when unattributed to a route.
		if k, n := classifyEcho(s); k != model.SourceKindUnknown {
			return k, n
		}
		if k, n := classifyNetHTTP(s); k != model.SourceKindUnknown {
			return k, n
		}
		if k, n := classifyExpress(s); k != model.SourceKindUnknown {
			return k, n
		}
		if k, n := classifyFlask(s, pathParams); k != model.SourceKindUnknown {
			return k, n
		}
		if k, n := classifyFastAPI(s, pathParams); k != model.SourceKindUnknown {
			return k, n
		}
		return model.SourceKindUnknown, ""
	}
}

func classifyEcho(s string) (string, string) {
	if m := echoParamRe.FindStringSubmatch(s); len(m) == 2 {
		if v, ok := DecodeStringLiteral("go", m[1]); ok {
			return model.SourceKindPath, v
		}
	}
	if m := echoQueryParamRe.FindStringSubmatch(s); len(m) == 2 {
		if v, ok := DecodeStringLiteral("go", m[1]); ok {
			return model.SourceKindQuery, v
		}
	}
	if m := echoFormValueRe.FindStringSubmatch(s); len(m) == 2 {
		if v, ok := DecodeStringLiteral("go", m[1]); ok {
			return model.SourceKindBody, v
		}
	}
	if echoBindRe.MatchString(s) {
		return model.SourceKindBody, ""
	}
	if m := goHeaderGetRe.FindStringSubmatch(s); len(m) == 2 {
		if v, ok := DecodeStringLiteral("go", m[1]); ok {
			return model.SourceKindHeader, v
		}
	}
	if m := echoCookieRe.FindStringSubmatch(s); len(m) == 2 {
		if v, ok := DecodeStringLiteral("go", m[1]); ok {
			return model.SourceKindCookie, v
		}
	}
	return model.SourceKindUnknown, ""
}

func classifyNetHTTP(s string) (string, string) {
	// D7 explicitly specifies r.FormValue -> unknown because it mixes query and body.
	if netHTTPFormValueRe.MatchString(s) {
		return model.SourceKindUnknown, ""
	}
	if m := netHTTPPathValueRe.FindStringSubmatch(s); len(m) == 2 {
		if v, ok := DecodeStringLiteral("go", m[1]); ok {
			return model.SourceKindPath, v
		}
	}
	if m := netHTTPQueryGetRe.FindStringSubmatch(s); len(m) == 2 {
		if v, ok := DecodeStringLiteral("go", m[1]); ok {
			return model.SourceKindQuery, v
		}
	}
	if m := goHeaderGetRe.FindStringSubmatch(s); len(m) == 2 {
		if v, ok := DecodeStringLiteral("go", m[1]); ok {
			return model.SourceKindHeader, v
		}
	}
	if m := netHTTPCookieRe.FindStringSubmatch(s); len(m) == 2 {
		if v, ok := DecodeStringLiteral("go", m[1]); ok {
			return model.SourceKindCookie, v
		}
	}
	if netHTTPBodyRe.MatchString(s) {
		return model.SourceKindBody, ""
	}
	return model.SourceKindUnknown, ""
}

func classifyExpress(s string) (string, string) {
	if m := expressPropRe.FindStringSubmatch(s); len(m) == 4 {
		prop := m[1]
		key := m[2]
		if key == "" && m[3] != "" {
			if v, ok := DecodeStringLiteral("js", m[3]); ok {
				key = v
			}
		}
		switch prop {
		case "params":
			return model.SourceKindPath, key
		case "query":
			return model.SourceKindQuery, key
		case "body":
			return model.SourceKindBody, key
		case "headers":
			return model.SourceKindHeader, key
		case "cookies":
			return model.SourceKindCookie, key
		}
	}
	if m := expressGetRe.FindStringSubmatch(s); len(m) == 2 {
		if v, ok := DecodeStringLiteral("js", m[1]); ok {
			return model.SourceKindHeader, v
		}
	}
	return model.SourceKindUnknown, ""
}

func classifyFastAPI(s string, pathParams map[string]bool) (string, string) {
	if m := fastAPIParamDefaultRe.FindStringSubmatch(s); len(m) == 3 {
		return fastAPIKind(m[2]), m[1]
	}
	if m := fastAPIDirectCallRe.FindStringSubmatch(s); len(m) == 2 {
		return fastAPIKind(m[1]), ""
	}
	// If it is a function parameter name (or bare identifier) listed in the route path -> path.
	if m := pyParamNameRe.FindStringSubmatch(s); len(m) == 2 {
		paramName := m[1]
		if pathParams[paramName] {
			return model.SourceKindPath, paramName
		}
	}
	return model.SourceKindUnknown, ""
}

func fastAPIKind(fn string) string {
	switch fn {
	case "Path":
		return model.SourceKindPath
	case "Query":
		return model.SourceKindQuery
	case "Header":
		return model.SourceKindHeader
	case "Cookie":
		return model.SourceKindCookie
	case "Body":
		return model.SourceKindBody
	default:
		return model.SourceKindUnknown
	}
}

func classifyFlask(s string, pathParams map[string]bool) (string, string) {
	if flaskGetJSONRe.MatchString(s) {
		return model.SourceKindBody, ""
	}
	if m := flaskRequestAttrRe.FindStringSubmatch(s); len(m) == 4 {
		attr := m[1]
		rawKey := m[2]
		if rawKey == "" {
			rawKey = m[3]
		}
		key := ""
		if rawKey != "" {
			if v, ok := DecodeStringLiteral("python", rawKey); ok {
				key = v
			}
		}
		switch attr {
		case "args":
			return model.SourceKindQuery, key
		case "form", "json":
			return model.SourceKindBody, key
		case "headers":
			return model.SourceKindHeader, key
		case "cookies":
			return model.SourceKindCookie, key
		}
	}
	if m := pyParamNameRe.FindStringSubmatch(s); len(m) == 2 {
		paramName := m[1]
		if pathParams[paramName] {
			return model.SourceKindPath, paramName
		}
	}
	return model.SourceKindUnknown, ""
}
