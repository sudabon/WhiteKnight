package normalize

import (
	"slices"
	"strings"

	"github.com/sudabon/whiteknight/internal/model"
)

// oauthFlowTypes are the oauth2 flow keys in byte order.
var oauthFlowTypes = []string{"authorizationCode", "clientCredentials", "implicit", "password"}

// authSchemes normalizes components.securitySchemes in name order. Invalid
// schemes are excluded with a security_scheme_invalid warning. URLs are kept
// as values and never contacted.
func (b *builder) authSchemes(components *node) []model.AuthScheme {
	schemes := components.get("securitySchemes")
	if !schemes.isMapping() {
		return []model.AuthScheme{}
	}
	out := make([]model.AuthScheme, 0, len(schemes.keys))
	for i, name := range schemes.keys {
		ptr := pointer("components", "securitySchemes", name)
		n, targetPtr, ok := b.deref(schemes.vals[i], ptr)
		if !ok {
			continue
		}
		s, reason := authScheme(name, n)
		if reason != "" {
			b.warn(WarnSecuritySchemeInvalid, targetPtr, "security scheme %s is invalid: %s", quote(name), reason)
			continue
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b model.AuthScheme) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// authScheme converts one security scheme, or returns why it is invalid.
func authScheme(name string, n *node) (model.AuthScheme, string) {
	if !n.isMapping() {
		return model.AuthScheme{}, "it is not a mapping"
	}
	s := model.AuthScheme{Name: name, Type: n.str("type")}
	switch s.Type {
	case model.AuthTypeAPIKey:
		s.In, s.ParamName = n.str("in"), n.str("name")
		if s.In != model.ParamInQuery && s.In != model.ParamInHeader && s.In != model.ParamInCookie {
			return s, "apiKey must be in query, header or cookie"
		}
		if s.ParamName == "" {
			return s, "apiKey has no name"
		}
	case model.AuthTypeHTTP:
		s.Scheme, s.BearerFormat = strings.ToLower(n.str("scheme")), n.str("bearerFormat")
		if s.Scheme == "" {
			return s, "http has no scheme"
		}
	case model.AuthTypeOAuth2:
		flows := n.get("flows")
		if !flows.isMapping() {
			return s, "oauth2 has no flows"
		}
		for _, flowType := range oauthFlowTypes {
			f := flows.get(flowType)
			if !f.isMapping() {
				continue
			}
			flow := model.OAuthFlow{
				Type:             flowType,
				AuthorizationURL: f.str("authorizationUrl"),
				TokenURL:         f.str("tokenUrl"),
				RefreshURL:       f.str("refreshUrl"),
			}
			if scopes := f.get("scopes"); scopes.isMapping() && len(scopes.keys) > 0 {
				flow.Scopes = slices.Sorted(slices.Values(scopes.keys))
			}
			s.Flows = append(s.Flows, flow)
		}
		if len(s.Flows) == 0 {
			return s, "oauth2 has no supported flow"
		}
	case model.AuthTypeOpenIDConnect:
		s.OpenIDConnectURL = n.str("openIdConnectUrl")
		if s.OpenIDConnectURL == "" {
			return s, "openIdConnect has no openIdConnectUrl"
		}
	case model.AuthTypeMutualTLS:
	case "":
		return s, "it has no type"
	default:
		return s, "type " + quote(s.Type) + " is not supported"
	}
	return s, ""
}

// authRequirement derives the requirement of an operation from its security,
// else the root security.
func (b *builder) authRequirement(op *node, opPtr string, rootReq *model.AuthRequirement) (model.AuthRequirement, error) {
	sec := op.field("security")
	if sec == nil {
		if rootReq != nil {
			return cloneRequirement(*rootReq), nil
		}
		return model.AuthRequirement{Status: model.AuthStatusUnspecified, Origin: model.AuthOriginUnspecified}, nil
	}
	return b.securityRequirement(sec, child(opPtr, "security"), model.AuthOriginOperation)
}

// securityRequirement converts a security list; undefined scheme names are
// kept and reported with security_scheme_undefined.
func (b *builder) securityRequirement(sec *node, ptr, origin string) (model.AuthRequirement, error) {
	if !sec.isSequence() {
		return model.AuthRequirement{}, newError(CodeInvalidStructure, ptr, "security must be a list of requirement objects")
	}
	req := model.AuthRequirement{Status: model.AuthStatusRequired, Origin: origin, Alternatives: [][]model.SchemeRequirement{}}
	if len(sec.items) == 0 {
		req.Status = model.AuthStatusNone
		req.Alternatives = nil
		return req, nil
	}
	for i, item := range sec.items {
		itemPtr := childIndex(ptr, i)
		if !item.isMapping() {
			return model.AuthRequirement{}, newError(CodeInvalidStructure, itemPtr, "a security requirement must be a mapping")
		}
		alt := make([]model.SchemeRequirement, 0, len(item.keys))
		for j, name := range item.keys {
			sr := model.SchemeRequirement{Scheme: name}
			if scopes := item.vals[j]; scopes.isSequence() {
				for _, s := range scopes.items {
					if s.kind == scalarNode {
						sr.Scopes = append(sr.Scopes, s.value)
					}
				}
			}
			if !b.schemeNames[name] {
				b.warn(WarnSecuritySchemeUndefined, itemPtr, "security scheme %s is not defined", quote(name))
			}
			alt = append(alt, sr)
		}
		slices.SortFunc(alt, func(a, b model.SchemeRequirement) int { return strings.Compare(a.Scheme, b.Scheme) })
		if len(alt) == 0 {
			req.Status = model.AuthStatusOptional
		}
		req.Alternatives = append(req.Alternatives, alt)
	}
	return req, nil
}

func cloneRequirement(r model.AuthRequirement) model.AuthRequirement {
	if r.Alternatives != nil {
		alts := make([][]model.SchemeRequirement, len(r.Alternatives))
		for i, alt := range r.Alternatives {
			alts[i] = make([]model.SchemeRequirement, len(alt))
			for j, sr := range alt {
				alts[i][j] = model.SchemeRequirement{Scheme: sr.Scheme, Scopes: slices.Clone(sr.Scopes)}
			}
		}
		r.Alternatives = alts
	}
	return r
}
