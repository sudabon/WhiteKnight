package main

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/sudabon/whiteknight/internal/llm/llmtest"
)

type stats struct {
	Requests         int64 `json:"requests"`
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
}

func newHandler() http.Handler {
	usage := llmtest.Usage{PromptTokens: 120, CompletionTokens: 30}
	fake := llmtest.New()
	fake.SetScenario(llmtest.Scenario{
		Model:   "e2e-fake-model",
		Content: "Deterministic test completion.",
		Usage:   &usage,
	})
	mux := http.NewServeMux()
	mux.Handle("POST /v1/chat/completions", fake.Handler())
	mux.HandleFunc("GET /__wk/stats", func(w http.ResponseWriter, r *http.Request) {
		count := int64(fake.RequestCount())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(stats{
			Requests:         count,
			PromptTokens:     count * usage.PromptTokens,
			CompletionTokens: count * usage.CompletionTokens,
		})
	})
	return mux
}

func main() {
	server := &http.Server{
		Addr:              "0.0.0.0:8080",
		Handler:           newHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}
