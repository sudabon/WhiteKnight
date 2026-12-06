package plan

import (
	"cmp"
	"encoding/base64"
	"net/http"
	"net/textproto"
	"slices"
	"unicode/utf8"

	"github.com/sudabon/whiteknight/internal/authctx"
	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/mask"
)

// RenderedHeader is a single HTTP header entry in a dry-run request view.
type RenderedHeader struct {
	Name        string `json:"name"`
	Value       string `json:"value"`
	Placeholder bool   `json:"placeholder,omitempty"`
}

// RenderedRequest is a masked dry-run representation of a PlannedRequest.
type RenderedRequest struct {
	AuthCtx      string           `json:"auth_ctx"`
	Method       string           `json:"method"`
	URL          string           `json:"url"`
	Headers      []RenderedHeader `json:"headers"`
	Body         string           `json:"body"`
	BodyEncoding string           `json:"body_encoding"`
	Note         string           `json:"note"`
}

// Render transforms persisted planned requests and credential bindings into
// masked dry-run entries suitable for GET /projects/{id}/candidates.
//
// Masking is applied to plan-derived URL, headers, body, and note first; then
// non-anonymous credential display headers are appended with placeholder=true so
// credential placeholders like "Bearer {{auth:userA}}" are never clobbered to "****".
func Render(pm *mask.ProjectMasker, reqs []checks.PlannedRequest, creds []CredBinding) []RenderedRequest {
	credByName := make(map[string][]HeaderDisplay, len(creds))
	for _, cb := range creds {
		credByName[cb.AuthCtx] = cb.Headers
	}

	out := make([]RenderedRequest, 0, len(reqs))
	for _, req := range reqs {
		hdrIn := make(http.Header, len(req.Headers))
		for k, v := range req.Headers {
			hdrIn.Set(textproto.CanonicalMIMEHeaderKey(k), v)
		}
		maskedHdrs := pm.Header(hdrIn)

		names := make([]string, 0, len(maskedHdrs))
		for k := range maskedHdrs {
			names = append(names, k)
		}
		slices.Sort(names)

		renderedHeaders := make([]RenderedHeader, 0, len(names)+1)
		for _, name := range names {
			for _, val := range maskedHdrs[name] {
				renderedHeaders = append(renderedHeaders, RenderedHeader{
					Name:  name,
					Value: val,
				})
			}
		}

		if req.AuthCtx != "" && req.AuthCtx != authctx.AnonymousName {
			if displays, ok := credByName[req.AuthCtx]; ok {
				sorted := slices.Clone(displays)
				slices.SortFunc(sorted, func(a, b HeaderDisplay) int {
					if c := cmp.Compare(a.Name, b.Name); c != 0 {
						return c
					}
					return cmp.Compare(a.Value, b.Value)
				})
				for _, d := range sorted {
					renderedHeaders = append(renderedHeaders, RenderedHeader{
						Name:        d.Name,
						Value:       d.Value,
						Placeholder: true,
					})
				}
			}
		}

		maskedBody := pm.Bytes(req.Body)
		bodyStr, encoding := encodeDryRunBody(maskedBody)

		out = append(out, RenderedRequest{
			AuthCtx:      req.AuthCtx,
			Method:       req.Method,
			URL:          pm.URL(req.URL),
			Headers:      renderedHeaders,
			Body:         bodyStr,
			BodyEncoding: encoding,
			Note:         pm.String(req.Note),
		})
	}
	return out
}

func encodeDryRunBody(body []byte) (string, string) {
	if utf8.Valid(body) {
		return string(body), "utf8"
	}
	return base64.StdEncoding.EncodeToString(body), "base64"
}
