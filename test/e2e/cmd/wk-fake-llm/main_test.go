package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestFakeLLMStats(t *testing.T) {
	stdout, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	originalStdout := os.Stdout
	os.Stdout = writer
	t.Cleanup(func() {
		os.Stdout = originalStdout
		_ = writer.Close()
		_ = stdout.Close()
	})

	const requestBody = `{"messages":[{"role":"user","content":"test-prompt-redaction-marker"}]}`
	handler := newHandler()
	for range 3 {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/chat/completions", strings.NewReader(requestBody)))
		if response.Code != http.StatusOK {
			t.Fatalf("completion response status = %d", response.Code)
		}
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/__wk/stats", nil))
	var got stats
	if err = json.Unmarshal(response.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || got != (stats{Requests: 3, PromptTokens: 360, CompletionTokens: 90}) {
		t.Fatalf("stats = %+v (HTTP %d)", got, response.Code)
	}
	os.Stdout = originalStdout
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(stdout)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(output), "test-prompt-redaction-marker") {
		t.Fatal("the fake logged the prompt")
	}
}
