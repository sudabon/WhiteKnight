package normalize

import (
	"slices"
	"strings"

	"github.com/sudabon/whiteknight/internal/model"
)

// methodOrder is the operation keys in the fixed endpoint order.
var methodOrder = []struct{ key, method string }{
	{"get", model.MethodGet},
	{"head", model.MethodHead},
	{"post", model.MethodPost},
	{"put", model.MethodPut},
	{"patch", model.MethodPatch},
	{"delete", model.MethodDelete},
	{"options", model.MethodOptions},
	{"trace", model.MethodTrace},
}

type pathEntry struct {
	path string
	item *node
	ptr  string
}

// endpoints creates one endpoint per path and method, ordered by path bytes
// and then by the fixed method order. webhooks and callbacks are never read.
func (b *builder) endpoints(rootReq *model.AuthRequirement) error {
	paths := b.root.field("paths")
	if paths == nil {
		return newError(CodeNoEndpoints, "", "the document defines no paths")
	}
	if !paths.isMapping() {
		return newError(CodeInvalidStructure, "#/paths", "paths must be a mapping")
	}
	entries, err := b.pathEntries(paths)
	if err != nil {
		return err
	}
	for _, e := range entries {
		itemServers := b.servers(e.item.get("servers"), model.ServerLevelPath)
		for _, m := range methodOrder {
			op := e.item.get(m.key)
			if op == nil {
				continue
			}
			opPtr := child(e.ptr, m.key)
			if !op.isMapping() {
				return newError(CodeInvalidStructure, opPtr, "an operation must be a mapping")
			}
			if len(b.model.Endpoints) >= b.lim.MaxEndpoints {
				return newError(CodeLimitExceeded, opPtr, "the document has more than %d endpoints", b.lim.MaxEndpoints)
			}
			if err := b.budget.spend(1); err != nil {
				return err
			}
			ep, err := b.endpoint(m.method, e, op, opPtr, rootReq, itemServers)
			if err != nil {
				return err
			}
			b.model.Endpoints = append(b.model.Endpoints, ep)
			b.opPtrs = append(b.opPtrs, opPtr)
		}
	}
	if len(b.model.Endpoints) == 0 {
		return newError(CodeNoEndpoints, "#/paths", "the document defines no operations under paths")
	}
	return nil
}

// pathEntries returns the usable path items in byte order. Items behind a
// failed reference are excluded; of paths that differ only in template
// variable names the first is kept.
func (b *builder) pathEntries(paths *node) ([]pathEntry, error) {
	var entries []pathEntry
	for i, p := range paths.keys {
		if strings.HasPrefix(p, "x-") {
			continue
		}
		ptr := pointer("paths", p)
		if !strings.HasPrefix(p, "/") {
			return nil, newError(CodeInvalidStructure, ptr, "path %s must start with /", quote(p))
		}
		item, itemPtr, ok := b.deref(paths.vals[i], ptr)
		if !ok {
			continue
		}
		if !item.isMapping() {
			return nil, newError(CodeInvalidStructure, itemPtr, "a path item must be a mapping")
		}
		entries = append(entries, pathEntry{path: p, item: item, ptr: itemPtr})
	}
	slices.SortFunc(entries, func(a, b pathEntry) int { return strings.Compare(a.path, b.path) })
	shapes := make(map[string]string, len(entries))
	kept := entries[:0]
	for _, e := range entries {
		shape := templateShape(e.path)
		if first, dup := shapes[shape]; dup {
			b.warn(WarnDuplicatePathTemplate, pointer("paths", e.path), "path %s differs from %s only in template variable names and is ignored", quote(e.path), quote(first))
			continue
		}
		shapes[shape] = e.path
		kept = append(kept, e)
	}
	return kept, nil
}

func (b *builder) endpoint(method string, e pathEntry, op *node, opPtr string, rootReq *model.AuthRequirement, itemServers []model.Server) (model.Endpoint, error) {
	ep := model.Endpoint{
		ID:           method + " " + e.path,
		Method:       method,
		PathTemplate: e.path,
		OperationID:  op.str("operationId"),
		Summary:      op.str("summary"),
		Description:  op.str("description"),
		Tags:         op.stringList("tags"),
		Deprecated:   op.isTrue("deprecated"),
	}
	var err error
	if ep.Params, err = b.params(e, op, opPtr); err != nil {
		return ep, err
	}
	if err = b.requestBody(&ep, op, opPtr); err != nil {
		return ep, err
	}
	if err = b.responses(&ep, op, opPtr); err != nil {
		return ep, err
	}
	if ep.AuthRequired, err = b.authRequirement(op, opPtr, rootReq); err != nil {
		return ep, err
	}
	ep.Servers = effectiveServers(b.servers(op.get("servers"), model.ServerLevelOperation), itemServers, b.model.Servers)
	return ep, nil
}

// templateVars returns the distinct template variable names in order.
func templateVars(path string) []string {
	var vars []string
	for {
		start := strings.IndexByte(path, '{')
		if start < 0 {
			return vars
		}
		end := strings.IndexByte(path[start:], '}')
		if end < 0 {
			return vars
		}
		if name := path[start+1 : start+end]; name != "" && !slices.Contains(vars, name) {
			vars = append(vars, name)
		}
		path = path[start+end+1:]
	}
}

// templateShape replaces template variable names with nothing ("/a/{}").
func templateShape(path string) string {
	var sb strings.Builder
	for {
		start := strings.IndexByte(path, '{')
		if start < 0 {
			break
		}
		end := strings.IndexByte(path[start:], '}')
		if end < 0 {
			break
		}
		sb.WriteString(path[:start+1])
		sb.WriteByte('}')
		path = path[start+end+1:]
	}
	sb.WriteString(path)
	return sb.String()
}
