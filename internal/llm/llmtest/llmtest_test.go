package llmtest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sudabon/whiteknight/internal/llm/llmtest"
)

type answer struct {
	status   int
	location string
	body     []byte
}

func post(t *testing.T, client *http.Client, url, body string, header map[string]string) answer {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return answer{status: resp.StatusCode, location: resp.Header.Get("Location"), body: b}
}

type completionView struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage *struct {
		PromptTokens     int64 `json:"prompt_tokens"`
		CompletionTokens int64 `json:"completion_tokens"`
	} `json:"usage"`
}

func decode(t *testing.T, b []byte) completionView {
	t.Helper()
	var v completionView
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("decode %s: %v", b, err)
	}
	return v
}

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// exercise runs the shared checks against a fake served at baseURL.
func exercise(t *testing.T, fake *llmtest.Fake, baseURL string) {
	t.Helper()
	endpoint := baseURL + "/v1/chat/completions"

	// Default scenario, with request recording.
	a := post(t, noRedirect, endpoint, `{"model":"m","messages":[]}`, map[string]string{"Authorization": "Bearer k-1", "X-Test": "yes"})
	v := decode(t, a.body)
	if a.status != http.StatusOK || v.Model != llmtest.DefaultResponseModel || len(v.Choices) != 1 ||
		v.Choices[0].Message.Content != "fake completion" || v.Choices[0].FinishReason != "stop" ||
		v.Usage == nil || v.Usage.PromptTokens != 10 || v.Usage.CompletionTokens != 5 {
		t.Errorf("default answer = %d %s", a.status, a.body)
	}
	reqs := fake.Requests()
	if len(reqs) != 1 || fake.RequestCount() != 1 {
		t.Fatalf("recorded %d requests, want 1", len(reqs))
	}
	if r := reqs[0]; r.Method != http.MethodPost || r.Path != "/v1/chat/completions" ||
		r.Header.Get("Authorization") != "Bearer k-1" || r.Header.Get("X-Test") != "yes" ||
		string(r.Body) != `{"model":"m","messages":[]}` {
		t.Errorf("recorded request = %+v body=%s", r, r.Body)
	}

	// Content, model, finish reason, and no usage.
	fake.SetScenario(llmtest.Scenario{Content: "hello", Model: "other-model", FinishReason: "length"})
	v = decode(t, post(t, noRedirect, endpoint, `{}`, nil).body)
	if v.Usage != nil || v.Model != "other-model" || v.Choices[0].Message.Content != "hello" || v.Choices[0].FinishReason != "length" {
		t.Errorf("no-usage answer = %+v", v)
	}

	// Error status.
	fake.SetScenario(llmtest.Scenario{Status: http.StatusInternalServerError})
	if a = post(t, noRedirect, endpoint, `{}`, nil); a.status != http.StatusInternalServerError || !json.Valid(a.body) {
		t.Errorf("500 answer = %d %s", a.status, a.body)
	}

	// Invalid JSON.
	fake.SetScenario(llmtest.Scenario{InvalidJSON: true})
	if a = post(t, noRedirect, endpoint, `{}`, nil); a.status != http.StatusOK || json.Valid(a.body) {
		t.Errorf("invalid JSON answer = %d %s", a.status, a.body)
	}

	// Raw body.
	fake.SetScenario(llmtest.Scenario{RawBody: []byte(`{"choices":[]}`)})
	if a = post(t, noRedirect, endpoint, `{}`, nil); string(a.body) != `{"choices":[]}` {
		t.Errorf("raw answer = %s", a.body)
	}

	// Redirect.
	fake.SetScenario(llmtest.Scenario{RedirectTo: "http://elsewhere.example/v1/chat/completions"})
	if a = post(t, noRedirect, endpoint, `{}`, nil); a.status != http.StatusFound || a.location != "http://elsewhere.example/v1/chat/completions" {
		t.Errorf("redirect answer = %d location=%q", a.status, a.location)
	}

	// Delay and the maximum number of concurrent requests.
	fake.SetScenario(llmtest.Scenario{Content: "slow", Delay: 200 * time.Millisecond})
	start := time.Now()
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			if v := decode(t, post(t, noRedirect, endpoint, `{}`, nil).body); v.Choices[0].Message.Content != "slow" {
				t.Errorf("delayed answer = %+v", v)
			}
		})
	}
	wg.Wait()
	if elapsed := time.Since(start); elapsed < 200*time.Millisecond {
		t.Errorf("delayed answers took %s, want >= 200ms", elapsed)
	}
	if got := fake.MaxInFlight(); got != 3 {
		t.Errorf("MaxInFlight = %d, want 3", got)
	}
	if got := fake.RequestCount(); got != 9 {
		t.Errorf("RequestCount = %d, want 9", got)
	}
}

func TestFakeServer(t *testing.T) {
	srv := llmtest.NewServer()
	defer srv.Close()
	if srv.BaseURL() != srv.URL+"/v1" {
		t.Errorf("BaseURL = %s", srv.BaseURL())
	}
	exercise(t, srv.Fake, srv.URL)

	t.Run("delay ends when the client goes away", func(t *testing.T) {
		srv.SetScenario(llmtest.Scenario{Delay: time.Hour})
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/v1/chat/completions", bytes.NewReader(nil))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := noRedirect.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("request succeeded, want deadline error")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("error = %v", err)
		}
		// Close must not wait an hour for the abandoned handler.
	})
}

func TestHandlerOnFixedListener(t *testing.T) {
	fake := llmtest.New()
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: fake.Handler(), ReadHeaderTimeout: 5 * time.Second}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()
	defer func() {
		_ = srv.Close()
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve: %v", err)
		}
	}()

	exercise(t, fake, "http://"+l.Addr().String())
}
