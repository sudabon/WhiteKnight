package normalize

import (
	"slices"
	"strings"

	"github.com/sudabon/whiteknight/internal/model"
)

// mediaTypeTiers are the supported media types in priority order; within a
// tier the first media type in byte order wins.
var mediaTypeTiers = []func(essence string) bool{
	func(e string) bool { return e == "application/json" },
	func(e string) bool { return strings.HasSuffix(e, "+json") },
	func(e string) bool { return e == "application/x-www-form-urlencoded" },
	func(e string) bool { return e == "multipart/form-data" },
}

// selectMediaType returns the preferred supported media type of keys.
func selectMediaType(keys []string) (string, bool) {
	sorted := slices.Sorted(slices.Values(keys))
	for _, tier := range mediaTypeTiers {
		for _, k := range sorted {
			if tier(mediaEssence(k)) {
				return k, true
			}
		}
	}
	return "", false
}

// mediaEssence returns the lowercase type/subtype without parameters.
func mediaEssence(mt string) string {
	essence, _, _ := strings.Cut(mt, ";")
	return strings.ToLower(strings.TrimSpace(essence))
}

// requestBody sets the request media type, schema and required flag, and
// expands the top-level properties of an object schema into body parameters.
func (b *builder) requestBody(ep *model.Endpoint, op *node, opPtr string) error {
	rb := op.get("requestBody")
	if rb == nil {
		return nil
	}
	rb, rbPtr, ok := b.deref(rb, child(opPtr, "requestBody"))
	if !ok || !rb.isMapping() {
		return nil
	}
	ep.ReqBodyRequired = rb.isTrue("required")
	content := rb.get("content")
	if !content.isMapping() || len(content.keys) == 0 {
		return nil
	}
	mt, supported := selectMediaType(content.keys)
	if !supported {
		mt = slices.Min(content.keys)
		b.warn(WarnUnsupportedMediaType, child(rbPtr, "content"), "request body has no supported media type; %s is kept without body parameters", quote(mt))
	}
	ep.ReqMediaType = mt
	if schema := content.get(mt).get("schema"); schema != nil {
		var err error
		if ep.ReqSchema, err = b.schemaNode(schema, child(rbPtr, "content", mt, "schema"), 0); err != nil {
			return err
		}
	}
	obj := b.model.ResolveSchema(ep.ReqSchema)
	if !supported || obj == nil || obj.Type != model.TypeObject {
		return nil
	}
	for _, prop := range obj.Properties {
		p := model.Param{Name: prop.Name, In: model.ParamInBody, Required: slices.Contains(obj.Required, prop.Name), Schema: prop.Schema}
		resolved := b.model.ResolveSchema(prop.Schema)
		setParamType(&p, resolved)
		p.Example, p.ExampleSource = schemaExample(resolved)
		ep.Params = append(ep.Params, p)
	}
	return nil
}

type response struct {
	status string
	n      *node
	ptr    string
}

// responses records every defined status and the primary response: the
// smallest 2xx status, else 2XX, else default.
func (b *builder) responses(ep *model.Endpoint, op *node, opPtr string) error {
	rs := op.get("responses")
	if !rs.isMapping() {
		return nil
	}
	var list []response
	for i, status := range rs.keys {
		if strings.HasPrefix(status, "x-") {
			continue
		}
		r, ptr, ok := b.deref(rs.vals[i], child(opPtr, "responses", status))
		if !ok {
			continue
		}
		list = append(list, response{status: status, n: r, ptr: ptr})
		ep.ResponseStatuses = append(ep.ResponseStatuses, status)
	}
	slices.Sort(ep.ResponseStatuses)
	primary, ok := primaryResponse(list)
	if !ok {
		return nil
	}
	ep.RespStatus = primary.status
	content := primary.n.get("content")
	if !content.isMapping() || len(content.keys) == 0 {
		return nil
	}
	mt, ok := selectMediaType(content.keys)
	if !ok {
		mt = slices.Min(content.keys)
	}
	ep.RespMediaType = mt
	if schema := content.get(mt).get("schema"); schema != nil {
		var err error
		if ep.RespSchema, err = b.schemaNode(schema, child(primary.ptr, "content", mt, "schema"), 0); err != nil {
			return err
		}
	}
	return nil
}

func primaryResponse(list []response) (response, bool) {
	var best *response
	for i, r := range list {
		if isSuccessCode(r.status) && (best == nil || r.status < best.status) {
			best = &list[i]
		}
	}
	if best != nil {
		return *best, true
	}
	for _, want := range []string{"2XX", "default"} {
		for _, r := range list {
			if strings.EqualFold(r.status, want) {
				return r, true
			}
		}
	}
	return response{}, false
}

// isSuccessCode reports whether status is a three-digit 2xx code.
func isSuccessCode(status string) bool {
	return len(status) == 3 && status[0] == '2' && isDigit(status[1]) && isDigit(status[2])
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
