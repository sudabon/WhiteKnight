package sqli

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
	"strconv"
	"strings"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
)

const (
	anonymousName    = "anonymous"
	maxBaseValueLen  = 64
	defaultBaseValue = "1"
)

type probeStage string

const (
	stageBoolean probeStage = "boolean"
	stageTiming  probeStage = "timing"
)

type plannedProbe struct {
	index    int
	stage    probeStage
	round    int
	role     probeRole
	ctx      injectContext
	dialect  string
	delaySec int
	fragment string
	request  checks.PlannedRequest
}

type sqliPlan struct {
	endpoint    *model.Endpoint
	targetParam model.Param
	baseValue   string
	authCtx     string
	contexts    []injectContext
	dialects    []string
	delaySec    int
	boolRounds  int
	timeRounds  int
	probes      []plannedProbe
	requests    []checks.PlannedRequest
}

// Plan generates the deterministic, pre-validated two-stage verification plan
// for c, or returns a *checks.NotPlannableError explaining why it cannot be
// planned.
func (c *Check) Plan(ctx context.Context, cand checks.Candidate, env *checks.TargetEnv) ([]checks.PlannedRequest, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p, err := c.buildPlan(cand, env)
	if err != nil {
		return nil, err
	}
	return p.requests, nil
}

// buildPlan derives the complete plan deterministically from the candidate,
// target environment, and Check configuration. Both Plan and Verify call it so
// the requests sent during Verify match the approved dry-run plan exactly.
func (c *Check) buildPlan(cand checks.Candidate, env *checks.TargetEnv) (*sqliPlan, error) {
	if env == nil || env.BaseURL == nil {
		return nil, errors.New("sqli: target base URL is required")
	}
	ep, ok := env.Model.EndpointByID(cand.Endpoint.ID)
	if !ok {
		return nil, fmt.Errorf("sqli: endpoint %q is not in the canonical model", cand.Endpoint.ID)
	}

	// 1. Only GET endpoints are eligible (non-destructive scope).
	if ep.Method != model.MethodGet {
		return nil, notPlannable("%s は副作用を伴いうるメソッドのため非破壊 SQLi Check の対象外（GET のみ対象）: %s", ep.Method, ep.ID)
	}

	// 2. Parse discriminator "<in>:<name>" and locate target parameter.
	paramIn, paramName, ok := strings.Cut(cand.Discriminator, ":")
	if !ok || paramIn == "" || paramName == "" {
		return nil, notPlannable("候補の discriminator %q が `<位置>:<パラメータ名>` 形式でない: %s", cand.Discriminator, ep.ID)
	}
	if paramIn != model.ParamInQuery && paramIn != model.ParamInPath {
		return nil, notPlannable("対象パラメータ `%s` の位置 %q は計画対象外（query または path のみ対象）: %s", paramName, paramIn, ep.ID)
	}

	var targetParam model.Param
	foundParam := false
	for _, p := range ep.Params {
		if p.In == paramIn && p.Name == paramName {
			targetParam = p
			foundParam = true
			break
		}
	}
	if !foundParam {
		return nil, notPlannable("対象パラメータ `%s`（%s）がエンドポイント定義に無い: %s", paramName, paramIn, ep.ID)
	}
	if isCompositeParamType(env.Model, targetParam) {
		return nil, notPlannable("対象パラメータ `%s` の型 %q は配列・オブジェクトのため計画対象外: %s", targetParam.Name, effectiveParamType(env.Model, targetParam), ep.ID)
	}

	// 3. Reject required cookie parameters (other than target, which is already query/path).
	for _, p := range ep.Params {
		if p.In == model.ParamInCookie && p.Required {
			return nil, notPlannable("対象以外の必須パラメータ `%s` が cookie 位置のため計画不可: %s", p.Name, ep.ID)
		}
	}

	// 4. Select authentication context.
	authCtx, err := selectAuthContext(ep, env)
	if err != nil {
		return nil, err
	}

	// 5. Compute base value for target parameter and fixed values for other required parameters.
	baseValue := resolveBaseValue(targetParam)
	otherPathValues := make(map[string]string)
	otherQueryValues := make(map[string]string)
	headers := requiredHeaders(ep, env)

	for _, p := range ep.Params {
		if p.In == targetParam.In && p.Name == targetParam.Name {
			continue
		}
		if !p.Required {
			continue
		}
		switch p.In {
		case model.ParamInPath:
			otherPathValues[p.Name] = resolveOtherRequiredValue(p)
		case model.ParamInQuery:
			otherQueryValues[p.Name] = resolveOtherRequiredValue(p)
		}
	}

	// 6. Determine injection contexts.
	contexts := []injectContext{contextString}
	if isDecimalInteger(baseValue) {
		contexts = append(contexts, contextNumeric)
	}

	fragFn := c.fragmentBuilder
	if fragFn == nil {
		fragFn = buildFragment
	}

	p := &sqliPlan{
		endpoint:    ep,
		targetParam: targetParam,
		baseValue:   baseValue,
		authCtx:     authCtx,
		contexts:    contexts,
		dialects:    slices.Clone(c.cfg.Dialects),
		delaySec:    c.cfg.TimeDelaySeconds,
		boolRounds:  c.cfg.BooleanRounds,
		timeRounds:  c.cfg.TimingRounds,
	}

	addProbe := func(stage probeStage, round, totalRounds int, role probeRole, ictx injectContext, dialect string) error {
		delayForFrag := c.cfg.TimeDelaySeconds
		frag, fErr := fragFn(role, ictx, dialect, delayForFrag)
		if fErr != nil {
			return notPlannable("ペイロード生成エラー: %v", fErr)
		}
		if viol := validateFragment(frag, role, ictx, dialect, delayForFrag); viol != nil {
			return notPlannable("ペイロード安全規則違反により計画を中止した: %v", viol)
		}

		targetVal := baseValue + frag
		targetURL, uErr := buildTargetURL(env.BaseURL, ep, targetParam, targetVal, otherPathValues, otherQueryValues)
		if uErr != nil {
			return uErr
		}

		req := checks.PlannedRequest{
			AuthCtx: authCtx,
			Method:  model.MethodGet,
			URL:     targetURL,
			Headers: maps.Clone(headers),
			Note:    formatProbeNote(stage, round, totalRounds, role, ictx, dialect, c.cfg.TimeDelaySeconds),
		}
		idx := len(p.probes)
		p.probes = append(p.probes, plannedProbe{
			index:    idx,
			stage:    stage,
			round:    round,
			role:     role,
			ctx:      ictx,
			dialect:  dialect,
			delaySec: delayForFrag,
			fragment: frag,
			request:  req,
		})
		p.requests = append(p.requests, req)
		return nil
	}

	// Stage 1: Boolean differential stage.
	for round := 1; round <= c.cfg.BooleanRounds; round++ {
		if err := addProbe(stageBoolean, round, c.cfg.BooleanRounds, roleBaseline, "", ""); err != nil {
			return nil, err
		}
		for _, ictx := range contexts {
			if err := addProbe(stageBoolean, round, c.cfg.BooleanRounds, roleBoolTrue, ictx, ""); err != nil {
				return nil, err
			}
			if err := addProbe(stageBoolean, round, c.cfg.BooleanRounds, roleBoolFalse, ictx, ""); err != nil {
				return nil, err
			}
		}
	}

	// Stage 2: Time-delay stage.
	for round := 1; round <= c.cfg.TimingRounds; round++ {
		if err := addProbe(stageTiming, round, c.cfg.TimingRounds, roleBaseline, "", ""); err != nil {
			return nil, err
		}
		for _, ictx := range contexts {
			for _, dialect := range c.cfg.Dialects {
				if err := addProbe(stageTiming, round, c.cfg.TimingRounds, roleTimeDelay, ictx, dialect); err != nil {
					return nil, err
				}
			}
		}
	}

	return p, nil
}

func notPlannable(format string, args ...any) *checks.NotPlannableError {
	return &checks.NotPlannableError{Reason: fmt.Sprintf(format, args...)}
}

func effectiveParamType(m *model.CanonicalModel, p model.Param) string {
	if p.Type != "" && p.Type != model.TypeUnknown {
		return p.Type
	}
	if p.Schema != nil {
		resolved := m.ResolveSchema(p.Schema)
		if resolved != nil && resolved.Type != "" {
			return resolved.Type
		}
	}
	return p.Type
}

func isCompositeParamType(m *model.CanonicalModel, p model.Param) bool {
	t := effectiveParamType(m, p)
	return t == model.TypeArray || t == model.TypeObject
}

func endpointRequiresAuth(ep *model.Endpoint) bool {
	switch ep.AuthRequired.Status {
	case model.AuthStatusRequired:
		return true
	case model.AuthStatusNone, model.AuthStatusOptional:
		return false
	default:
		return ep.AuthInferred != nil && ep.AuthInferred.Status == model.AuthStatusRequired
	}
}

func selectAuthContext(ep *model.Endpoint, env *checks.TargetEnv) (string, error) {
	if !endpointRequiresAuth(ep) {
		return anonymousName, nil
	}
	var names []string
	for _, info := range env.AuthContexts {
		if info.Name != "" && info.Name != anonymousName {
			names = append(names, info.Name)
		}
	}
	if len(names) == 0 {
		return "", notPlannable("認証必須のエンドポイントだが非匿名の認証コンテキストが登録されていない: %s", ep.ID)
	}
	slices.Sort(names)
	return names[0], nil
}

func resolveBaseValue(p model.Param) string {
	if val, ok := scalarExample(p.Example); ok && isSafeBaseValue(val) {
		return val
	}
	return defaultBaseValue
}

func resolveOtherRequiredValue(p model.Param) string {
	if val, ok := scalarExample(p.Example); ok && val != "" {
		return val
	}
	if p.Type == model.TypeBoolean {
		return "true"
	}
	return defaultBaseValue
}

func isSafeBaseValue(s string) bool {
	if len(s) == 0 || len(s) > maxBaseValueLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if isASCIIAlnum(b) || b == '_' || b == '-' || b == '.' || b == ' ' {
			continue
		}
		return false
	}
	return true
}

func isDecimalInteger(s string) bool {
	if len(s) == 0 {
		return false
	}
	i := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return false
		}
		i = 1
	}
	for ; i < len(s); i++ {
		if !isASCIIDigit(s[i]) {
			return false
		}
	}
	_, err := strconv.ParseInt(s, 10, 64)
	return err == nil
}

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

func requiredHeaders(ep *model.Endpoint, env *checks.TargetEnv) map[string]string {
	forbidden := map[string]bool{
		"Authorization":       true,
		"Proxy-Authorization": true,
		"Cookie":              true,
		"Host":                true,
		"Content-Length":      true,
		"Transfer-Encoding":   true,
		"Connection":          true,
	}
	for _, info := range env.AuthContexts {
		for _, name := range info.CredentialHeaders {
			forbidden[textproto.CanonicalMIMEHeaderKey(name)] = true
		}
	}
	var headers map[string]string
	for _, p := range ep.Params {
		if p.In != model.ParamInHeader || !p.Required {
			continue
		}
		name := textproto.CanonicalMIMEHeaderKey(p.Name)
		if forbidden[name] {
			continue
		}
		if headers == nil {
			headers = make(map[string]string)
		}
		headers[name] = resolveOtherRequiredValue(p)
	}
	return headers
}

func buildTargetURL(
	base *url.URL,
	ep *model.Endpoint,
	targetParam model.Param,
	targetValue string,
	otherPathValues map[string]string,
	otherQueryValues map[string]string,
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
		var val string
		if targetParam.In == model.ParamInPath && name == targetParam.Name {
			val = targetValue
		} else if v, ok := otherPathValues[name]; ok {
			val = v
		} else {
			val = defaultBaseValue
		}
		escaped.WriteString(url.PathEscape(val))
		rest = rest[open+closing+1:]
	}

	query := url.Values{}
	for k, v := range otherQueryValues {
		query.Set(k, v)
	}
	if targetParam.In == model.ParamInQuery {
		query.Set(targetParam.Name, targetValue)
	}

	target := *base
	target.User = nil
	target.Fragment = ""
	target.RawFragment = ""
	unescaped, err := url.PathUnescape(escaped.String())
	if err != nil {
		return "", fmt.Errorf("sqli: build URL path for %s: %w", ep.ID, err)
	}
	target.Path = unescaped
	target.RawPath = escaped.String()
	target.RawQuery = query.Encode()
	return target.String(), nil
}

func escapeLiteral(s string) string {
	parts := strings.Split(s, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

func formatProbeNote(stage probeStage, round, totalRounds int, role probeRole, ictx injectContext, dialect string, delaySec int) string {
	stageLabel := "真偽"
	delayLabel := "-"
	if stage == stageTiming {
		stageLabel = "時間差"
		delayLabel = fmt.Sprintf("%ds", delaySec)
	}
	var roleLabel string
	switch role {
	case roleBaseline:
		roleLabel = "ベースライン"
	case roleBoolTrue:
		roleLabel = "真条件"
	case roleBoolFalse:
		roleLabel = "偽条件"
	case roleTimeDelay:
		roleLabel = "時間差"
	default:
		roleLabel = string(role)
	}
	ctxLabel := "-"
	if ictx != "" {
		ctxLabel = string(ictx)
	}
	dialectLabel := "-"
	if dialect != "" {
		dialectLabel = dialect
	}
	return fmt.Sprintf("[%s] round %d/%d %s (context=%s dialect=%s delay=%s)",
		stageLabel, round, totalRounds, roleLabel, ctxLabel, dialectLabel, delayLabel)
}
