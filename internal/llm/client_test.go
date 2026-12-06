package llm_test

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/llm/llmtest"
)

var oneMessage = []llm.Message{{Role: llm.RoleUser, Content: "hello"}}

func newFake(t *testing.T) *llmtest.Server {
	t.Helper()
	fake := llmtest.NewServer()
	t.Cleanup(fake.Close)
	return fake
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func TestClient_RequestShape(t *testing.T) {
	fake := newFake(t)
	fake.SetScenario(llmtest.Scenario{Content: "answer", FinishReason: "length", Model: "served-model", Usage: &llmtest.Usage{PromptTokens: 12, CompletionTokens: 3}})
	cfg := enabledConfig(t, fake.BaseURL())

	res := llm.ClientSend(t.Context(), cfg, nil, []llm.Message{
		{Role: llm.RoleSystem, Content: "be brief"},
		{Role: llm.RoleUser, Content: "hello <b>&</b>"},
	}, 0, nil)
	if res.Err != nil {
		t.Fatalf("send: %v", res.Err)
	}
	if res.Status != http.StatusOK || res.Content != "answer" || res.FinishReason != "length" || res.ResponseModel != "served-model" ||
		res.PromptTokens == nil || *res.PromptTokens != 12 || res.CompletionTokens == nil || *res.CompletionTokens != 3 || !res.Wrote {
		t.Errorf("result = %+v", res)
	}

	reqs := fake.Requests()
	if len(reqs) != 1 {
		t.Fatalf("fake received %d requests, want 1", len(reqs))
	}
	r := reqs[0]
	if r.Method != http.MethodPost || r.Path != "/v1/chat/completions" || r.Header.Get("Content-Type") != "application/json" {
		t.Errorf("request = %s %s %v", r.Method, r.Path, r.Header)
	}
	if !strings.Contains(string(r.Body), `"model":"local-model"`) || !strings.Contains(string(r.Body), `"stream":false`) {
		t.Errorf("body lacks model or stream:false: %s", r.Body)
	}
	if _, ok := r.Header["Authorization"]; ok {
		t.Errorf("Authorization sent without an API key: %v", r.Header)
	}
	body := sentBody(t, fake, 0)
	if got := sortedKeys(body); !slices.Equal(got, []string{"max_tokens", "messages", "model", "stream"}) {
		t.Errorf("body keys = %v (no tools/functions/temperature expected)", got)
	}
	if body["max_tokens"] != float64(1024) {
		t.Errorf("max_tokens = %v, want 1024", body["max_tokens"])
	}
	if got := sentContents(t, fake, 0); !slices.Equal(got, []string{"be brief", "hello <b>&</b>"}) {
		t.Errorf("contents = %q", got)
	}
}

func TestClient_EndpointFromBaseURL(t *testing.T) {
	fake := newFake(t)
	for _, base := range []string{fake.URL, fake.URL + "/", fake.URL + "/v1/", fake.URL + "/api/openai/v1"} {
		before := fake.RequestCount()
		if res := llm.ClientSend(t.Context(), enabledConfig(t, base), nil, oneMessage, 0, nil); res.Err != nil {
			t.Fatalf("%s: %v", base, res.Err)
		}
		u, _ := url.Parse(base)
		want := strings.TrimSuffix(u.Path, "/") + "/chat/completions"
		if got := fake.Requests()[before].Path; got != want {
			t.Errorf("base %s: path = %s, want %s", base, got, want)
		}
	}
}

func TestClient_Authorization(t *testing.T) {
	fake := newFake(t)
	cfg := enabledConfig(t, fake.BaseURL())
	cfg.APIKey = llm.NewAPIKey(testAPIKey)
	if res := llm.ClientSend(t.Context(), cfg, nil, oneMessage, 0, nil); res.Err != nil {
		t.Fatal(res.Err)
	}
	if got := fake.Requests()[0].Header.Values("Authorization"); !slices.Equal(got, []string{"Bearer " + testAPIKey}) {
		t.Errorf("Authorization = %q", got)
	}
}

func TestClient_OutputLimitAndTemperature(t *testing.T) {
	fake := newFake(t)
	temp := 0.2
	cases := []struct {
		name      string
		param     llm.MaxTokensParam
		requested int
		temp      *float64
		wantKey   string
		wantLimit float64
	}{
		{"caller above config is clamped", llm.ParamMaxTokens, 8192, nil, "max_tokens", 1024},
		{"caller below config is kept", llm.ParamMaxTokens, 100, nil, "max_tokens", 100},
		{"zero uses config", llm.ParamMaxTokens, 0, &temp, "max_tokens", 1024},
		{"max_completion_tokens", llm.ParamMaxCompletionTokens, 8192, nil, "max_completion_tokens", 1024},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := enabledConfig(t, fake.BaseURL())
			cfg.MaxTokensParam = tc.param
			if res := llm.ClientSend(t.Context(), cfg, nil, oneMessage, tc.requested, tc.temp); res.Err != nil {
				t.Fatal(res.Err)
			}
			body := sentBody(t, fake, i)
			if body[tc.wantKey] != tc.wantLimit {
				t.Errorf("%s = %v, want %v (body keys %v)", tc.wantKey, body[tc.wantKey], tc.wantLimit, sortedKeys(body))
			}
			other := "max_completion_tokens"
			if tc.wantKey == other {
				other = "max_tokens"
			}
			if _, ok := body[other]; ok {
				t.Errorf("both output limit keys sent: %v", sortedKeys(body))
			}
			temperature, hasTemp := body["temperature"]
			if tc.temp == nil && hasTemp {
				t.Errorf("temperature sent although unset: %v", temperature)
			}
			if tc.temp != nil && temperature != *tc.temp {
				t.Errorf("temperature = %v, want %v", temperature, *tc.temp)
			}
			for _, k := range []string{"tools", "functions", "tool_choice", "function_call", "response_format"} {
				if _, ok := body[k]; ok {
					t.Errorf("body contains %q", k)
				}
			}
		})
	}
}

func TestClient_RedirectNotFollowed(t *testing.T) {
	target := newFake(t)
	fake := newFake(t)
	fake.SetScenario(llmtest.Scenario{RedirectTo: target.URL + "/v1/chat/completions"})
	res := llm.ClientSend(t.Context(), enabledConfig(t, fake.BaseURL()), nil, oneMessage, 0, nil)
	wantKind(t, res.Err, llm.ErrUpstreamError)
	if res.Status != http.StatusFound {
		t.Errorf("status = %d, want 302", res.Status)
	}
	if n := target.RequestCount(); n != 0 {
		t.Errorf("redirect target received %d requests, want 0", n)
	}
}

func TestClient_IgnoresProxyEnvironment(t *testing.T) {
	fake := newFake(t)
	var lc net.ListenConfig
	proxy, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := proxy.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = conn.Close()
		}
	}()
	defer func() { _ = proxy.Close() }()

	proxyURL := "http://" + proxy.Addr().String()
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(k, proxyURL)
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	// Loopback targets are never proxied by Go, so use a non-loopback name and
	// map only that name to the fake; any other address is dialed as is.
	fakeAddr := strings.TrimPrefix(fake.URL, "http://")
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address == "llm.internal:8000" {
			address = fakeAddr
		}
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
	res := llm.ClientSend(t.Context(), enabledConfig(t, "http://llm.internal:8000/v1"), dial, oneMessage, 0, nil)
	if res.Err != nil {
		t.Fatalf("send: %v", res.Err)
	}
	if n := accepted.Load(); n != 0 {
		t.Errorf("proxy accepted %d connections, want 0", n)
	}
	if n := fake.RequestCount(); n != 1 {
		t.Errorf("LLM endpoint received %d requests, want 1", n)
	}
}

func TestClient_UpstreamErrors(t *testing.T) {
	t.Run("500 is not resent", func(t *testing.T) {
		fake := newFake(t)
		fake.SetScenario(llmtest.Scenario{Status: http.StatusInternalServerError})
		res := llm.ClientSend(t.Context(), enabledConfig(t, fake.BaseURL()), nil, oneMessage, 0, nil)
		wantKind(t, res.Err, llm.ErrUpstreamError)
		if res.Status != http.StatusInternalServerError || res.Content != "" {
			t.Errorf("result = %+v", res)
		}
		if n := fake.RequestCount(); n != 1 {
			t.Errorf("fake received %d requests, want exactly 1", n)
		}
	})
	t.Run("connection refused", func(t *testing.T) {
		var lc net.ListenConfig
		l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		_ = l.Close()
		res := llm.ClientSend(t.Context(), enabledConfig(t, "http://"+addr+"/v1"), nil, oneMessage, 0, nil)
		wantKind(t, res.Err, llm.ErrUpstreamError)
		if res.Wrote || res.Status != 0 {
			t.Errorf("result = %+v, want nothing written and no status", res)
		}
	})
}

func TestClient_InvalidResponses(t *testing.T) {
	cases := []struct {
		name     string
		scenario llmtest.Scenario
	}{
		{"not JSON", llmtest.Scenario{InvalidJSON: true}},
		{"JSON array", llmtest.Scenario{RawBody: []byte(`[]`)}},
		{"null", llmtest.Scenario{RawBody: []byte(`null`)}},
		{"empty choices", llmtest.Scenario{RawBody: []byte(`{"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":0}}`)}},
		{"missing choices", llmtest.Scenario{RawBody: []byte(`{"model":"m"}`)}},
		{"no message", llmtest.Scenario{RawBody: []byte(`{"choices":[{"finish_reason":"stop"}]}`)}},
		{"null content", llmtest.Scenario{RawBody: []byte(`{"choices":[{"message":{"content":null}}]}`)}},
		{"number content", llmtest.Scenario{RawBody: []byte(`{"choices":[{"message":{"content":42}}]}`)}},
		{"object content", llmtest.Scenario{RawBody: []byte(`{"choices":[{"message":{"content":{"text":"x"}}}]}`)}},
		{"array content", llmtest.Scenario{RawBody: []byte(`{"choices":[{"message":{"content":[{"type":"text","text":"x"}]}}]}`)}},
		{"trailing garbage", llmtest.Scenario{RawBody: []byte(`{"choices":[{"message":{"content":"x"}}]} extra`)}},
		{"over 4 MiB", llmtest.Scenario{RawBody: []byte(`{"choices":[{"message":{"content":"` + strings.Repeat("a", 4<<20) + `"}}]}`)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFake(t)
			fake.SetScenario(tc.scenario)
			res := llm.ClientSend(t.Context(), enabledConfig(t, fake.BaseURL()), nil, oneMessage, 0, nil)
			wantKind(t, res.Err, llm.ErrInvalidResponse)
			if res.Content != "" {
				t.Errorf("content returned on invalid response: %d bytes", len(res.Content))
			}
		})
	}

	t.Run("usage of an invalid response is kept", func(t *testing.T) {
		fake := newFake(t)
		fake.SetScenario(llmtest.Scenario{RawBody: []byte(`{"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":0}}`)})
		res := llm.ClientSend(t.Context(), enabledConfig(t, fake.BaseURL()), nil, oneMessage, 0, nil)
		if res.PromptTokens == nil || *res.PromptTokens != 7 || res.CompletionTokens == nil || *res.CompletionTokens != 0 {
			t.Errorf("usage = %v / %v", res.PromptTokens, res.CompletionTokens)
		}
	})
}

func TestClient_UsageValidation(t *testing.T) {
	cases := []struct {
		name               string
		usage              string
		wantIn, wantOut    int64
		wantInOK, wantOKOK bool
	}{
		{"valid", `{"prompt_tokens":120,"completion_tokens":30}`, 120, 30, true, true},
		{"missing completion", `{"prompt_tokens":120}`, 120, 0, true, false},
		{"negative prompt", `{"prompt_tokens":-1,"completion_tokens":30}`, 0, 30, false, true},
		{"fractional", `{"prompt_tokens":1.5,"completion_tokens":30}`, 0, 30, false, true},
		{"string", `{"prompt_tokens":"120","completion_tokens":"30"}`, 0, 0, false, false},
		{"null", `null`, 0, 0, false, false},
		{"not an object", `"usage"`, 0, 0, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFake(t)
			fake.SetScenario(llmtest.Scenario{RawBody: []byte(`{"model":"m","choices":[{"message":{"content":"ok"},"finish_reason":"stop"}],"usage":` + tc.usage + `}`)})
			res := llm.ClientSend(t.Context(), enabledConfig(t, fake.BaseURL()), nil, oneMessage, 0, nil)
			if res.Err != nil || res.Content != "ok" {
				t.Fatalf("result = %+v", res)
			}
			if (res.PromptTokens != nil) != tc.wantInOK || (res.PromptTokens != nil && *res.PromptTokens != tc.wantIn) {
				t.Errorf("prompt tokens = %v", res.PromptTokens)
			}
			if (res.CompletionTokens != nil) != tc.wantOKOK || (res.CompletionTokens != nil && *res.CompletionTokens != tc.wantOut) {
				t.Errorf("completion tokens = %v", res.CompletionTokens)
			}
		})
	}
}
