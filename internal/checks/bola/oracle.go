package bola

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/verify/oracle"
)

// exchange is one planned request as observed by Verify.
type exchange struct {
	principal string
	// sent is false when the request was skipped (invalid baseline or cancellation).
	sent bool
	obs  oracle.Observation
}

// victimResult holds the observations for one victim's object.
type victimResult struct {
	name     string
	id       string
	baseline exchange
	// others are the non-owner requests in plan order: the other eligible
	// contexts by name, then anonymous.
	others []exchange
}

// outcome classifies a non-owner's result.
type outcome int

const (
	outcomeUnknown outcome = iota
	outcomeExposed
	outcomeDenied
)

func (o outcome) label() string {
	switch o {
	case outcomeExposed:
		return "露出"
	case outcomeDenied:
		return "拒否"
	default:
		return "不明"
	}
}

// rule is a row of the per-victim decision table, applied in order.
type rule int

const (
	ruleBaselineInvalid rule = iota + 1
	rulePublicResource
	ruleExposed
	ruleAllDenied
	ruleOther
)

func (r rule) label() string {
	switch r {
	case ruleBaselineInvalid:
		return "規則1: ベースラインが無効"
	case rulePublicResource:
		return "規則2: 匿名で取得でき、認可要件が required でないため公開リソースの可能性"
	case ruleExposed:
		return "規則3: 非所有主体の露出"
	case ruleAllDenied:
		return "規則4: すべての非所有主体が拒否"
	default:
		return "規則5: 露出が無く、拒否以外の結果を含む"
	}
}

// baselineValid reports whether the owner's own request returned the object:
// a 2xx status, and for GET a non-empty body that is not JSON null, {} or [].
func baselineValid(method string, ex exchange) bool {
	if !ex.sent || oracle.Classify(ex.obs) != oracle.Status2xx {
		return false
	}
	if method == model.MethodHead {
		return true
	}
	body := bytes.TrimSpace(ex.obs.Body)
	if len(body) == 0 {
		return false
	}
	if v, ok := parseJSON(body); ok {
		switch x := v.(type) {
		case nil:
			return false
		case map[string]any:
			return len(x) > 0
		case []any:
			return len(x) > 0
		}
	}
	return true
}

// equivalent reports whether other returned the same object as base. Bodies
// are equal as normalized JSON or as bytes, or both are JSON objects whose ID
// field equals the requested ID and whose owner and tenant fields present in
// base are all equal. HEAD responses have no body to compare and are never
// equivalent; neither are missing or truncated responses.
func equivalent(method string, base, other exchange, obj *model.ObjectType, requestedID string) bool {
	if method == model.MethodHead || !base.sent || !other.sent {
		return false
	}
	cmp := oracle.EqualBody(base.obs, other.obs, oracle.Match{})
	if !cmp.Comparable {
		return false
	}
	if cmp.Equal {
		return true
	}
	return sameObject(base.obs.Body, other.obs.Body, obj, requestedID)
}

func sameObject(baseBody, otherBody []byte, obj *model.ObjectType, requestedID string) bool {
	if obj == nil || obj.IDField == "" {
		return false
	}
	baseValue, okBase := parseJSON(baseBody)
	otherValue, okOther := parseJSON(otherBody)
	baseObj, isBaseObj := baseValue.(map[string]any)
	otherObj, isOtherObj := otherValue.(map[string]any)
	if !okBase || !okOther || !isBaseObj || !isOtherObj {
		return false
	}
	baseID, okBase := scalarString(baseObj[obj.IDField])
	otherID, okOther := scalarString(otherObj[obj.IDField])
	if !okBase || !okOther || baseID != requestedID || otherID != requestedID {
		return false
	}
	for _, field := range append(append([]string(nil), obj.OwnerFields...), obj.TenantFields...) {
		want, present := baseObj[field]
		if !present {
			continue
		}
		got, present := otherObj[field]
		if !present || !jsonValueEqual(want, got) {
			return false
		}
	}
	return true
}

// classify maps a non-owner's result to exposed (2xx and equivalent to the
// baseline), denied (401, 403 or 404) or unknown (anything else, including
// 3xx, a non-equivalent 2xx, a send error and a request that was not sent).
func classify(method string, base, other exchange, obj *model.ObjectType, requestedID string) outcome {
	if !other.sent {
		return outcomeUnknown
	}
	switch oracle.Classify(other.obs) {
	case oracle.Status2xx:
		if equivalent(method, base, other, obj, requestedID) {
			return outcomeExposed
		}
		return outcomeUnknown
	case oracle.StatusDenied:
		return outcomeDenied
	default:
		return outcomeUnknown
	}
}

// decideVictim applies the decision table to one victim.
func decideVictim(method string, v victimResult, obj *model.ObjectType, auth model.AuthStatus) (checks.Verdict, rule) {
	if !baselineValid(method, v.baseline) {
		return checks.VerdictInconclusive, ruleBaselineInvalid
	}
	anyExposed, anonymousExposed, allDenied := false, false, true
	for _, other := range v.others {
		switch classify(method, v.baseline, other, obj, v.id) {
		case outcomeExposed:
			anyExposed = true
			anonymousExposed = anonymousExposed || other.principal == anonymousName
			allDenied = false
		case outcomeDenied:
		default:
			allDenied = false
		}
	}
	switch {
	case anonymousExposed && auth != model.AuthStatusRequired:
		return checks.VerdictInconclusive, rulePublicResource
	case anyExposed:
		return checks.VerdictVulnerable, ruleExposed
	case allDenied:
		return checks.VerdictNotVulnerable, ruleAllDenied
	default:
		return checks.VerdictInconclusive, ruleOther
	}
}

// decide aggregates the victims' verdicts: vulnerable if any victim is,
// not_vulnerable if all are, inconclusive otherwise.
func decide(verdicts []checks.Verdict) checks.Verdict {
	if len(verdicts) == 0 {
		return checks.VerdictInconclusive
	}
	allNotVulnerable := true
	for _, v := range verdicts {
		if v == checks.VerdictVulnerable {
			return checks.VerdictVulnerable
		}
		allNotVulnerable = allNotVulnerable && v == checks.VerdictNotVulnerable
	}
	if allNotVulnerable {
		return checks.VerdictNotVulnerable
	}
	return checks.VerdictInconclusive
}

// judge decides the candidate's verdict and renders the reasoning: one line per
// victim in victim order, with the principals in plan order, then the verdict.
// It writes only principal names, the object type, IDs, status codes, send
// error kinds and classifications, never bodies or credentials.
func judge(method string, obj *model.ObjectType, auth model.AuthStatus, results []victimResult, cancelled bool) (checks.Verdict, string) {
	var b strings.Builder
	verdicts := make([]checks.Verdict, 0, len(results))
	var exposedPairs []string
	for _, v := range results {
		verdict, r := decideVictim(method, v, obj, auth)
		verdicts = append(verdicts, verdict)

		validity := "無効"
		if baselineValid(method, v.baseline) {
			validity = "有効"
		}
		fmt.Fprintf(&b, "被害者 %s（%s %s）: ベースライン %s %s", v.name, obj.Kind, v.id, statusLabel(v.baseline), validity)
		for _, other := range v.others {
			o := classify(method, v.baseline, other, obj, v.id)
			fmt.Fprintf(&b, " / %s %s %s", other.principal, statusLabel(other), o.label())
			if o == outcomeExposed {
				exposedPairs = append(exposedPairs, fmt.Sprintf("%s→%s（%s %s）", other.principal, v.name, obj.Kind, v.id))
			}
		}
		fmt.Fprintf(&b, " → %s（%s）\n", verdict, r.label())
	}

	if cancelled {
		b.WriteString("判定: inconclusive（実行がキャンセルされたため、以降の要求を送信しなかった）")
		return checks.VerdictInconclusive, b.String()
	}
	verdict := decide(verdicts)
	switch verdict {
	case checks.VerdictVulnerable:
		fmt.Fprintf(&b, "判定: vulnerable（%s。露出した組: %s）", ruleExposed.label(), strings.Join(exposedPairs, ", "))
	case checks.VerdictNotVulnerable:
		b.WriteString("判定: not_vulnerable（すべての被害者で、すべての非所有主体が拒否された）")
	default:
		b.WriteString("判定: inconclusive（vulnerable の被害者が無く、not_vulnerable でない被害者がある）")
	}
	return verdict, b.String()
}

func statusLabel(ex exchange) string {
	switch {
	case !ex.sent:
		return "未送信"
	case ex.obs.Missing:
		return "送信エラー(" + errorKind(ex.obs.Err) + ")"
	default:
		return strconv.Itoa(ex.obs.Status)
	}
}

// Send error kinds written to the reasoning.
const (
	errKindNotPlanned = "not_planned"
	errKindOutOfScope = "out_of_scope"
	errKindTimeout    = "timeout"
	errKindCancelled  = "cancelled"
	errKindNetwork    = "network"
)

// Scope Gate rejections are recognized by message because this package must
// not import the transport package (see TestImportDirection); the matching is
// pinned by a test against the real transport errors.
var outOfScopePrefixes = []string{"transport: out of scope", "transport: request is out of scope"}

func errorKind(err error) string {
	switch {
	case errors.Is(err, checks.ErrNotPlanned):
		return errKindNotPlanned
	case anyInChain(err, func(e error) bool {
		for _, prefix := range outOfScopePrefixes {
			if strings.HasPrefix(e.Error(), prefix) {
				return true
			}
		}
		return false
	}):
		return errKindOutOfScope
	case errors.Is(err, context.Canceled):
		return errKindCancelled
	case errors.Is(err, context.DeadlineExceeded) || isNetTimeout(err):
		return errKindTimeout
	default:
		return errKindNetwork
	}
}

func isNetTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// anyInChain reports whether match holds for err or any error it wraps.
func anyInChain(err error, match func(error) bool) bool {
	if err == nil {
		return false
	}
	if match(err) {
		return true
	}
	switch x := err.(type) { //nolint:errorlint // Walks the wrap tree explicitly.
	case interface{ Unwrap() error }:
		return anyInChain(x.Unwrap(), match)
	case interface{ Unwrap() []error }:
		for _, inner := range x.Unwrap() {
			if anyInChain(inner, match) {
				return true
			}
		}
	}
	return false
}

func parseJSON(data []byte) (any, bool) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return v, true
}

// scalarString renders a JSON scalar as text so that 2001 and "2001" compare equal.
func scalarString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	case bool:
		return strconv.FormatBool(x), true
	default:
		return "", false
	}
}

// jsonValueEqual compares two decoded JSON values; maps marshal with sorted keys.
func jsonValueEqual(a, b any) bool {
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(ja, jb)
}
