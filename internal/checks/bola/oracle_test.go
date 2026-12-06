package bola

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/sudabon/whiteknight/internal/checks"
	"github.com/sudabon/whiteknight/internal/model"
	"github.com/sudabon/whiteknight/internal/transport"
	"github.com/sudabon/whiteknight/internal/verify/oracle"
)

var orderType = &model.ObjectType{Kind: "order", IDField: "id", OwnerFields: []string{"owner"}}

func got(principal string, status int, body string) exchange {
	return exchange{principal: principal, sent: true, obs: oracle.Observation{Status: status, Body: []byte(body)}}
}

func sendErr(principal string, err error) exchange {
	return exchange{principal: principal, sent: true, obs: oracle.Observation{Missing: true, Err: err}}
}

func notSent(principal string) exchange { return exchange{principal: principal} }

func TestEquivalence(t *testing.T) {
	base := got("userB", 200, `{"id":2001,"owner":"userB","fetched_at":"2026-12-06T10:00:00Z"}`)
	truncated := got("userA", 200, `{"id":2001,"owner":"userB","fetched_at":"2026-12-06T10:00:00Z"}`)
	truncated.obs.Truncated = true

	tests := []struct {
		name        string
		method      string
		base, other exchange
		want        bool
	}{
		{"バイト単位で同一", "GET", got("userB", 200, "plain body"), got("userA", 200, "plain body"), true},
		{"キー順だけが異なる JSON", "GET", got("userB", 200, `{"id":2001, "owner":"userB"}`), got("userA", 200, "{\n \"owner\": \"userB\",\"id\":2001}"), true},
		{"要求ごとに変わる項目だけが異なる", "GET", base, got("userA", 200, `{"id":2001,"owner":"userB","fetched_at":"2026-12-06T10:00:01Z"}`), true},
		{"別のオブジェクト", "GET", got("userB", 200, `{"id":2001,"owner":"userB"}`), got("userA", 200, `{"id":1001,"owner":"userA"}`), false},
		{"切り詰められた本文", "GET", base, truncated, false},
		{"数値と文字列の ID は等しい", "GET", base, got("userA", 200, `{"id":"2001","owner":"userB","fetched_at":"x"}`), true},
		{"所有者項目が異なる", "GET", base, got("userA", 200, `{"id":2001,"owner":"userA","fetched_at":"x"}`), false},
		{"所有者項目が欠ける", "GET", base, got("userA", 200, `{"id":2001,"fetched_at":"x"}`), false},
		{"HEAD は同等としない", "HEAD", got("userB", 200, ""), got("userA", 200, ""), false},
		{"送信エラーは同等としない", "GET", base, sendErr("userA", errors.New("boom")), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := equivalent(tt.method, tt.base, tt.other, orderType, "2001"); got != tt.want {
				t.Errorf("equivalent = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestBaselineValid(t *testing.T) {
	tests := []struct {
		name   string
		method string
		ex     exchange
		want   bool
	}{
		{"JSON オブジェクト", "GET", got("userB", 200, `{"id":2001}`), true},
		{"JSON でない本文", "GET", got("userB", 200, "order 2001"), true},
		{"空のベースライン", "GET", got("userB", 200, `{}`), false},
		{"空の配列", "GET", got("userB", 200, ` [] `), false},
		{"null", "GET", got("userB", 200, `null`), false},
		{"空の本文", "GET", got("userB", 204, ""), false},
		{"404", "GET", got("userB", 404, `{"error":"not_found"}`), false},
		{"送信エラー", "GET", sendErr("userB", errors.New("boom")), false},
		{"未送信", "GET", notSent("userB"), false},
		{"HEAD は 2xx だけで有効", "HEAD", got("userB", 200, ""), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := baselineValid(tt.method, tt.ex); got != tt.want {
				t.Errorf("baselineValid = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestClassify(t *testing.T) {
	base := got("userB", 200, `{"id":2001,"owner":"userB"}`)
	tests := []struct {
		name  string
		other exchange
		want  outcome
	}{
		{"同等な 2xx は露出", got("userA", 200, `{"owner":"userB","id":2001}`), outcomeExposed},
		{"同等でない 2xx は不明", got("userA", 200, `{"id":1001,"owner":"userA"}`), outcomeUnknown},
		{"401 は拒否", got("userA", 401, ""), outcomeDenied},
		{"403 は拒否", got("userA", 403, ""), outcomeDenied},
		{"404 は拒否", got("userA", 404, ""), outcomeDenied},
		{"3xx は不明", got("userA", 302, ""), outcomeUnknown},
		{"その他の 4xx は不明", got("userA", 400, ""), outcomeUnknown},
		{"5xx は不明", got("userA", 500, ""), outcomeUnknown},
		{"送信エラーは不明", sendErr("userA", errors.New("boom")), outcomeUnknown},
		{"未送信は不明", notSent("userA"), outcomeUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classify("GET", base, tt.other, orderType, "2001"); got != tt.want {
				t.Errorf("classify = %v, want %v", got, tt.want)
			}
		})
	}
}

// victim builds a result whose others are listed in plan order.
func victim(name, id string, baseline exchange, others ...exchange) victimResult {
	return victimResult{name: name, id: id, baseline: baseline, others: others}
}

const (
	bodyA = `{"id":1001,"owner":"userA"}`
	bodyB = `{"id":2001,"owner":"userB"}`
)

func TestDecide(t *testing.T) {
	tests := []struct {
		name    string
		auth    model.AuthStatus
		results []victimResult
		want    checks.Verdict
		reason  []string
	}{
		{
			name: "他主体が所有者のオブジェクトを取得できる", auth: model.AuthStatusRequired,
			results: []victimResult{victim("userB", "2001", got("userB", 200, bodyB), got("userA", 200, bodyB), got("anonymous", 401, ""))},
			want:    checks.VerdictVulnerable, reason: []string{"規則3"},
		},
		{
			name: "全主体が拒否される", auth: model.AuthStatusRequired,
			results: []victimResult{
				victim("userA", "1001", got("userA", 200, bodyA), got("userB", 404, ""), got("anonymous", 401, "")),
				victim("userB", "2001", got("userB", 200, bodyB), got("userA", 404, ""), got("anonymous", 401, "")),
			},
			want: checks.VerdictNotVulnerable, reason: []string{"規則4"},
		},
		{
			name: "一部の主体の結果が不明", auth: model.AuthStatusRequired,
			results: []victimResult{victim("userB", "2001", got("userB", 200, bodyB), got("admin", 500, ""), got("userA", 404, ""), got("anonymous", 401, ""))},
			want:    checks.VerdictInconclusive, reason: []string{"規則5"},
		},
		{
			name: "公開リソースの可能性", auth: model.AuthStatusNone,
			results: []victimResult{victim("userB", "2001", got("userB", 200, bodyB), got("userA", 200, bodyB), got("anonymous", 200, bodyB))},
			want:    checks.VerdictInconclusive, reason: []string{"規則2", "公開リソースの可能性"},
		},
		{
			name: "認証必須なのに匿名で取得できる", auth: model.AuthStatusRequired,
			results: []victimResult{victim("userB", "2001", got("userB", 200, bodyB), got("userA", 404, ""), got("anonymous", 200, bodyB))},
			want:    checks.VerdictVulnerable, reason: []string{"anonymous→userB"},
		},
		{
			name: "ベースラインが失敗する", auth: model.AuthStatusRequired,
			results: []victimResult{
				victim("userA", "1001", got("userA", 401, ""), notSent("userB"), notSent("anonymous")),
				victim("userB", "2001", got("userB", 401, ""), notSent("userA"), notSent("anonymous")),
			},
			want: checks.VerdictInconclusive, reason: []string{"規則1", "ベースライン 401 無効", "未送信"},
		},
		{
			name: "リダイレクト応答", auth: model.AuthStatusRequired,
			results: []victimResult{victim("userB", "2001", got("userB", 200, bodyB), got("userA", 302, ""), got("anonymous", 401, ""))},
			want:    checks.VerdictInconclusive, reason: []string{"userA 302 不明"},
		},
		{
			name: "被害者ごとの結果が混在する", auth: model.AuthStatusRequired,
			results: []victimResult{
				victim("userA", "1001", got("userA", 200, bodyA), got("userB", 200, bodyA), got("anonymous", 401, "")),
				victim("userB", "2001", got("userB", 200, bodyB), got("userA", 500, ""), got("anonymous", 401, "")),
			},
			want: checks.VerdictVulnerable, reason: []string{"userB→userA"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			verdict, reasoning := judge("GET", orderType, tt.auth, tt.results, false)
			if verdict != tt.want {
				t.Errorf("verdict = %s, want %s\n%s", verdict, tt.want, reasoning)
			}
			for _, part := range tt.reason {
				if !strings.Contains(reasoning, part) {
					t.Errorf("reasoning does not contain %q:\n%s", part, reasoning)
				}
			}
		})
	}

	if verdict, reasoning := judge("GET", orderType, model.AuthStatusRequired,
		[]victimResult{victim("userB", "2001", got("userB", 200, bodyB), got("userA", 200, bodyB), notSent("anonymous"))}, true); verdict != checks.VerdictInconclusive || !strings.Contains(reasoning, "キャンセル") {
		t.Errorf("cancelled judge = %s, %q; want inconclusive with the cancellation", verdict, reasoning)
	}
}

func TestReasoning(t *testing.T) {
	const token = "eyJhbGciOiJIUzI1NiJ9.secret-looking-token"
	body := fmt.Sprintf(`{"id":2001,"owner":"userB","session":"%s"}`, token)
	results := []victimResult{
		victim("admin", "3001", got("admin", 200, `{"id":3001,"owner":"admin"}`), got("userA", 404, ""), got("userB", 404, ""), got("anonymous", 401, "")),
		victim("userB", "2001", got("userB", 200, body), got("admin", 404, ""), got("userA", 200, body), sendErr("anonymous", context.DeadlineExceeded)),
	}
	verdict, reasoning := judge("GET", orderType, model.AuthStatusRequired, results, false)
	if verdict != checks.VerdictVulnerable {
		t.Fatalf("verdict = %s, want vulnerable", verdict)
	}
	want := "被害者 admin（order 3001）: ベースライン 200 有効 / userA 404 拒否 / userB 404 拒否 / anonymous 401 拒否 → not_vulnerable（規則4: すべての非所有主体が拒否）\n" +
		"被害者 userB（order 2001）: ベースライン 200 有効 / admin 404 拒否 / userA 200 露出 / anonymous 送信エラー(timeout) 不明 → vulnerable（規則3: 非所有主体の露出）\n" +
		"判定: vulnerable（規則3: 非所有主体の露出。露出した組: userA→userB（order 2001））"
	if reasoning != want {
		t.Errorf("reasoning =\n%s\nwant\n%s", reasoning, want)
	}
	for _, secret := range []string{token, "session", "Bearer", "wk-target-token"} {
		if strings.Contains(reasoning, secret) {
			t.Errorf("reasoning contains %q", secret)
		}
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

var _ net.Error = timeoutErr{}

func TestErrorKind(t *testing.T) {
	tests := []struct {
		err  error
		want string
	}{
		{fmt.Errorf("guard: %w", checks.ErrNotPlanned), errKindNotPlanned},
		{&transport.ScopeError{Reason: transport.ReasonHostNotAllowed, Host: "example.com"}, errKindOutOfScope},
		{fmt.Errorf("send: %w", &transport.ScopeError{Reason: transport.ReasonInternalAddressBlocked, Host: "10.0.0.1"}), errKindOutOfScope},
		{transport.ErrOutOfScope, errKindOutOfScope},
		{fmt.Errorf("%w: GET %q: %w", transport.ErrTimeout, "t", context.DeadlineExceeded), errKindTimeout},
		{&net.OpError{Op: "dial", Err: timeoutErr{}}, errKindTimeout},
		{context.Canceled, errKindCancelled},
		{errors.Join(errors.New("a"), &transport.ScopeError{Host: "h"}), errKindOutOfScope},
		{&net.OpError{Op: "dial", Err: errors.New("connection refused")}, errKindNetwork},
		{errors.New("boom"), errKindNetwork},
	}
	for _, tt := range tests {
		if got := errorKind(tt.err); got != tt.want {
			t.Errorf("errorKind(%v) = %q, want %q", tt.err, got, tt.want)
		}
	}
}
