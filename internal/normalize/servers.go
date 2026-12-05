package normalize

import (
	"slices"
	"strings"

	"github.com/sudabon/whiteknight/internal/model"
)

// servers returns the servers of a servers list in declaration order, or nil
// when none are declared. URLs are kept as values and never contacted.
func (b *builder) servers(list *node, level string) []model.Server {
	if !list.isSequence() {
		return nil
	}
	var out []model.Server
	for _, item := range list.items {
		url := item.str("url")
		if !item.isMapping() || url == "" {
			continue
		}
		s := model.Server{URL: url, Level: level}
		defaults := make(map[string]string)
		if vars := item.get("variables"); vars.isMapping() {
			for i, name := range vars.keys {
				v := vars.vals[i]
				sv := model.ServerVariable{Name: name, Default: v.str("default"), Enum: v.stringList("enum")}
				defaults[name] = sv.Default
				s.Variables = append(s.Variables, sv)
			}
			slices.SortFunc(s.Variables, func(a, b model.ServerVariable) int { return strings.Compare(a.Name, b.Name) })
		}
		s.ResolvedURL = substituteVariables(url, defaults)
		s.Host, s.BasePath = splitServerURL(s.ResolvedURL)
		out = append(out, s)
	}
	return out
}

// substituteVariables replaces {name} with the variable's default; unknown
// variables stay as written.
func substituteVariables(url string, defaults map[string]string) string {
	var sb strings.Builder
	for {
		start := strings.IndexByte(url, '{')
		if start < 0 {
			break
		}
		end := strings.IndexByte(url[start:], '}')
		if end < 0 {
			break
		}
		end += start
		sb.WriteString(url[:start])
		if v, ok := defaults[url[start+1:end]]; ok {
			sb.WriteString(v)
		} else {
			sb.WriteString(url[start : end+1])
		}
		url = url[end+1:]
	}
	sb.WriteString(url)
	return sb.String()
}

// splitServerURL returns the host (empty for a relative URL) and the base
// path without a trailing slash.
func splitServerURL(url string) (host, basePath string) {
	rest := url
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	} else if strings.HasPrefix(rest, "//") {
		rest = rest[2:]
	} else {
		return "", strings.TrimRight(rest, "/")
	}
	host, path, found := strings.Cut(rest, "/")
	if at := strings.LastIndexByte(host, '@'); at >= 0 {
		host = host[at+1:]
	}
	if !found {
		return host, ""
	}
	return host, strings.TrimRight("/"+path, "/")
}

// effectiveServers returns the servers of the nearest level that declares any.
func effectiveServers(levels ...[]model.Server) []model.Server {
	for _, l := range levels {
		if len(l) > 0 {
			return slices.Clone(l)
		}
	}
	return nil
}
