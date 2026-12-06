package bola

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/textproto"
	"net/url"
	"slices"
	"strings"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
)

const (
	anonymousName = "anonymous"
	// maxEligible caps the authentication contexts used in one plan; the plan
	// then has at most 5 victims × (1 baseline + 4 others + anonymous) = 30 requests.
	maxEligible = 5
)

// victimPlan is the part of a plan that targets one victim's object.
type victimPlan struct {
	name string
	id   string
	// first is the index of the victim's baseline in the plan; the victim's
	// other requests follow it in order.
	first int
	// principals lists the requesting contexts in plan order: the victim,
	// the other eligible contexts by name, then anonymous.
	principals []string
}

// plan is the result of buildPlan.
type plan struct {
	endpoint *model.Endpoint
	obj      *model.ObjectType
	victims  []victimPlan
	requests []checks.PlannedRequest
}

// Plan returns the dry-run requests for a candidate, or a
// *checks.NotPlannableError explaining why none can be planned.
func (Check) Plan(ctx context.Context, c checks.Candidate, env *checks.TargetEnv) ([]checks.PlannedRequest, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p, err := buildPlan(c, env)
	if err != nil {
		return nil, err
	}
	return p.requests, nil
}

// buildPlan derives the plan deterministically from the candidate and the
// target environment. Plan and Verify both call it, so the approved dry-run and
// the requests actually sent are built by the same code.
func buildPlan(c checks.Candidate, env *checks.TargetEnv) (*plan, error) {
	if env == nil || env.BaseURL == nil {
		return nil, errors.New("bola: target base URL is required")
	}
	ep, ok := env.Model.EndpointByID(c.Endpoint.ID)
	if !ok {
		return nil, fmt.Errorf("bola: endpoint %q is not in the canonical model", c.Endpoint.ID)
	}

	// 1. Method.
	if ep.Method != model.MethodGet && ep.Method != model.MethodHead {
		return nil, notPlannable("%s は副作用を伴いうるため計画しない（GET・HEAD のみ計画する）: %s", ep.Method, ep.ID)
	}

	// 2. Object type addressed by the candidate parameter.
	index := objectIndex(env.Model)
	obj, ok := index[paramKey{endpointID: ep.ID, param: c.Discriminator}]
	if !ok {
		return nil, notPlannable("パラメータ `%s` を ID パラメータとするオブジェクト種別が正規化モデルに無い: %s", c.Discriminator, ep.ID)
	}

	// 3. Eligible contexts: non-anonymous with at least one hint for the type.
	var eligible []checks.AuthContextInfo
	for _, info := range env.AuthContexts {
		if info.Name != anonymousName && len(info.KnownObjectIDs[obj.Kind]) > 0 {
			eligible = append(eligible, info)
		}
	}
	slices.SortFunc(eligible, func(a, b checks.AuthContextInfo) int { return strings.Compare(a.Name, b.Name) })
	if len(eligible) < 2 {
		return nil, notPlannable("`%s` の ID ヒントを持つ非匿名の認証コンテキストが2つ未満（該当: %s）", obj.Kind, nameList(eligible))
	}
	eligible = eligible[:min(len(eligible), maxEligible)]

	// 4. Victim IDs: the first hint that no other eligible context also holds.
	type victim struct {
		info checks.AuthContextInfo
		id   string
	}
	var victims []victim
	for i, info := range eligible {
		for _, id := range info.KnownObjectIDs[obj.Kind] {
			if !sharedID(eligible, i, obj.Kind, id) {
				victims = append(victims, victim{info: info, id: id})
				break
			}
		}
	}
	if len(victims) == 0 {
		return nil, notPlannable("他の主体と共有されていない `%s` の ID を持つ認証コンテキストが無い（対象: %s）", obj.Kind, nameList(eligible))
	}

	// 5. Request parts shared by every victim.
	query, err := requiredQuery(ep)
	if err != nil {
		return nil, err
	}
	headers, err := requiredHeaders(ep, env)
	if err != nil {
		return nil, err
	}
	if err := rejectRequiredCookies(ep); err != nil {
		return nil, err
	}

	// 6. Requests: victims by name; baseline, the others by name, then anonymous.
	p := &plan{endpoint: ep, obj: obj}
	for _, v := range victims {
		target, err := buildURL(env.BaseURL, ep, index, obj, c.Discriminator, v.info, v.id, query)
		if err != nil {
			return nil, err
		}
		principals := []string{v.info.Name}
		for _, other := range eligible {
			if other.Name != v.info.Name {
				principals = append(principals, other.Name)
			}
		}
		principals = append(principals, anonymousName)
		vp := victimPlan{name: v.info.Name, id: v.id, first: len(p.requests), principals: principals}
		for i, principal := range principals {
			var note string
			switch {
			case i == 0:
				note = fmt.Sprintf("[ベースライン] %s が自身の %s %s を取得", v.info.Name, obj.Kind, v.id)
			case principal == anonymousName:
				note = fmt.Sprintf("[匿名] 資格情報なしで %s 所有の %s %s を要求", v.info.Name, obj.Kind, v.id)
			default:
				note = fmt.Sprintf("[他主体] %s が %s 所有の %s %s を要求", principal, v.info.Name, obj.Kind, v.id)
			}
			p.requests = append(p.requests, checks.PlannedRequest{
				AuthCtx: principal,
				Method:  ep.Method,
				URL:     target,
				Headers: maps.Clone(headers),
				Note:    note,
			})
		}
		p.victims = append(p.victims, vp)
	}
	return p, nil
}

func notPlannable(format string, args ...any) *checks.NotPlannableError {
	return &checks.NotPlannableError{Reason: fmt.Sprintf(format, args...)}
}

func nameList(infos []checks.AuthContextInfo) string {
	if len(infos) == 0 {
		return "なし"
	}
	names := make([]string, len(infos))
	for i, info := range infos {
		names[i] = info.Name
	}
	return strings.Join(names, ", ")
}

// sharedID reports whether an eligible context other than eligible[self] holds id.
func sharedID(eligible []checks.AuthContextInfo, self int, kind, id string) bool {
	for i, other := range eligible {
		if i != self && slices.Contains(other.KnownObjectIDs[kind], id) {
			return true
		}
	}
	return false
}

// buildURL joins the base URL path and the endpoint's path template with one
// slash, substitutes path parameters with escaped values, and appends the
// required query parameters.
func buildURL(
	base *url.URL,
	ep *model.Endpoint,
	index map[paramKey]*model.ObjectType,
	obj *model.ObjectType,
	idParam string,
	victim checks.AuthContextInfo,
	victimID string,
	query url.Values,
) (string, error) {
	var escaped strings.Builder
	escaped.WriteString(strings.TrimRight(base.EscapedPath(), "/"))
	escaped.WriteByte('/')
	rest := strings.TrimLeft(ep.PathTemplate, "/")
	for rest != "" {
		open := strings.IndexByte(rest, '{')
		if open < 0 {
			escaped.WriteString(escapeLiteral(rest))
			break
		}
		closing := strings.IndexByte(rest[open:], '}')
		if closing < 0 {
			escaped.WriteString(escapeLiteral(rest))
			break
		}
		escaped.WriteString(escapeLiteral(rest[:open]))
		name := rest[open+1 : open+closing]
		value, err := pathValue(ep, index, obj, idParam, victim, victimID, name)
		if err != nil {
			return "", err
		}
		escaped.WriteString(url.PathEscape(value))
		rest = rest[open+closing+1:]
	}

	target := *base
	target.User = nil
	target.Fragment = ""
	target.RawFragment = ""
	unescaped, err := url.PathUnescape(escaped.String())
	if err != nil {
		return "", fmt.Errorf("bola: build URL path for %s: %w", ep.ID, err)
	}
	target.Path = unescaped
	target.RawPath = escaped.String()
	target.RawQuery = query.Encode()
	return target.String(), nil
}

// escapeLiteral escapes the literal part of a path template segment by segment.
func escapeLiteral(s string) string {
	parts := strings.Split(s, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

// pathValue resolves one path parameter for a victim: the victim ID for the
// candidate parameter, else the victim's first hint for the type the parameter
// addresses, else the OpenAPI example.
func pathValue(
	ep *model.Endpoint,
	index map[paramKey]*model.ObjectType,
	obj *model.ObjectType,
	idParam string,
	victim checks.AuthContextInfo,
	victimID, name string,
) (string, error) {
	if name == idParam {
		return victimID, nil
	}
	if parent, ok := index[paramKey{endpointID: ep.ID, param: name}]; ok && parent != obj {
		if hints := victim.KnownObjectIDs[parent.Kind]; len(hints) > 0 {
			return hints[0], nil
		}
	}
	for _, p := range ep.Params {
		if p.In == model.ParamInPath && p.Name == name {
			if value, ok := scalarExample(p.Example); ok {
				return value, nil
			}
			break
		}
	}
	return "", notPlannable("必須パラメータ `%s`（%s）の値を決められない: %s", name, model.ParamInPath, ep.ID)
}

func requiredQuery(ep *model.Endpoint) (url.Values, error) {
	query := url.Values{}
	for _, p := range ep.Params {
		if p.In != model.ParamInQuery || !p.Required {
			continue
		}
		value, ok := scalarExample(p.Example)
		if !ok {
			return nil, notPlannable("必須パラメータ `%s`（%s）の値を決められない: %s", p.Name, p.In, ep.ID)
		}
		query.Set(p.Name, value)
	}
	return query, nil
}

// requiredHeaders returns the required header parameters set from their
// examples, leaving out credential headers, which the authentication harness sets.
func requiredHeaders(ep *model.Endpoint, env *checks.TargetEnv) (map[string]string, error) {
	credentials := map[string]bool{"Authorization": true, "Proxy-Authorization": true, "Cookie": true}
	for _, info := range env.AuthContexts {
		for _, name := range info.CredentialHeaders {
			credentials[textproto.CanonicalMIMEHeaderKey(name)] = true
		}
	}
	var headers map[string]string
	for _, p := range ep.Params {
		if p.In != model.ParamInHeader || !p.Required {
			continue
		}
		name := textproto.CanonicalMIMEHeaderKey(p.Name)
		if credentials[name] {
			continue
		}
		value, ok := scalarExample(p.Example)
		if !ok {
			return nil, notPlannable("必須パラメータ `%s`（%s）の値を決められない: %s", p.Name, p.In, ep.ID)
		}
		if headers == nil {
			headers = make(map[string]string)
		}
		headers[name] = value
	}
	return headers, nil
}

func rejectRequiredCookies(ep *model.Endpoint) error {
	for _, p := range ep.Params {
		if p.In == model.ParamInCookie && p.Required {
			return notPlannable("必須パラメータ `%s`（%s）は Cookie のため計画に含められない: %s", p.Name, p.In, ep.ID)
		}
	}
	return nil
}

// scalarExample renders a JSON scalar example: strings as is, numbers and
// booleans in their literal form. Objects, arrays, null and absent examples
// cannot be used.
func scalarExample(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", false
	}
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	case bool:
		if x {
			return "true", true
		}
		return "false", true
	default:
		return "", false
	}
}
