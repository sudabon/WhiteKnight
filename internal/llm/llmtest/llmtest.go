// Package llmtest provides a fake OpenAI-compatible Chat Completions server
// for tests of code that calls the LLM through internal/llm.
//
// The fake answers every request with the current Scenario and records what it
// received. NewServer runs it on an httptest.Server; Handler exposes the same
// behavior for any listener (for example a fixed address in an E2E process).
package llmtest

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"time"
)

// DefaultResponseModel is the model name the fake reports unless a Scenario sets one.
const DefaultResponseModel = "fake-llm-1"

// Usage is the usage object of a response.
type Usage struct {
	PromptTokens     int64
	CompletionTokens int64
}

// Scenario describes how the fake answers.
type Scenario struct {
	// Status is the HTTP status code; 0 means 200.
	Status int
	// Content is the first choice's message content.
	Content string
	// FinishReason is the first choice's finish reason; empty means "stop".
	FinishReason string
	// Model is the response model; empty means DefaultResponseModel.
	Model string
	// Usage is included in the response when non-nil.
	Usage *Usage
	// Delay postpones the answer. It ends early when the client goes away.
	Delay time.Duration
	// RedirectTo, when set, answers 302 Found with this Location.
	RedirectTo string
	// InvalidJSON answers with a body that is not JSON.
	InvalidJSON bool
	// RawBody, when non-nil, is sent verbatim as the body (with Status).
	RawBody []byte
}

// DefaultScenario is the scenario of a new fake: a short completion with usage.
func DefaultScenario() Scenario {
	return Scenario{Content: "fake completion", Usage: &Usage{PromptTokens: 10, CompletionTokens: 5}}
}

// RecordedRequest is one request the fake received.
type RecordedRequest struct {
	Method string
	Path   string
	Header http.Header
	Body   []byte
}

// Fake is a fake OpenAI-compatible server. It is safe for concurrent use.
type Fake struct {
	mu          sync.Mutex
	scenario    Scenario
	requests    []RecordedRequest
	inFlight    int
	maxInFlight int
}

// New returns a Fake answering with DefaultScenario.
func New() *Fake {
	return &Fake{scenario: DefaultScenario()}
}

// SetScenario replaces the scenario used for subsequent requests.
func (f *Fake) SetScenario(s Scenario) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scenario = s
}

// Handler returns the fake as an http.Handler.
func (f *Fake) Handler() http.Handler {
	return http.HandlerFunc(f.serve)
}

// Requests returns copies of the received requests in arrival order.
func (f *Fake) Requests() []RecordedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]RecordedRequest, len(f.requests))
	for i, r := range f.requests {
		out[i] = RecordedRequest{Method: r.Method, Path: r.Path, Header: r.Header.Clone(), Body: slices.Clone(r.Body)}
	}
	return out
}

// RequestCount returns the number of received requests.
func (f *Fake) RequestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

// MaxInFlight returns the largest number of requests that were being processed at once.
func (f *Fake) MaxInFlight() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.maxInFlight
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)

	f.mu.Lock()
	f.requests = append(f.requests, RecordedRequest{Method: r.Method, Path: r.URL.Path, Header: r.Header.Clone(), Body: body})
	s := f.scenario
	f.inFlight++
	f.maxInFlight = max(f.maxInFlight, f.inFlight)
	f.mu.Unlock()
	// Leave the in-flight count before the answer is written, so a client that
	// starts its next request on receipt never overlaps this one.
	finish := sync.OnceFunc(func() {
		f.mu.Lock()
		f.inFlight--
		f.mu.Unlock()
	})
	defer finish()

	if s.Delay > 0 {
		timer := time.NewTimer(s.Delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.Context().Done():
			return
		}
	}

	if s.RedirectTo != "" {
		finish()
		http.Redirect(w, r, s.RedirectTo, http.StatusFound)
		return
	}

	status := s.Status
	if status == 0 {
		status = http.StatusOK
	}
	var payload []byte
	switch {
	case s.RawBody != nil:
		payload = s.RawBody
	case s.InvalidJSON:
		payload = []byte(`{"choices": [ this is not JSON`)
	case status < 200 || status > 299:
		payload = []byte(`{"error":{"message":"fake upstream error","type":"server_error"}}`)
	default:
		payload = completionJSON(s)
	}
	finish()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

type completionMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type completionChoice struct {
	Index        int               `json:"index"`
	Message      completionMessage `json:"message"`
	FinishReason string            `json:"finish_reason"`
}

type completionUsage struct {
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
	TotalTokens      int64 `json:"total_tokens"`
}

type completion struct {
	ID      string             `json:"id"`
	Object  string             `json:"object"`
	Created int64              `json:"created"`
	Model   string             `json:"model"`
	Choices []completionChoice `json:"choices"`
	Usage   *completionUsage   `json:"usage,omitempty"`
}

func completionJSON(s Scenario) []byte {
	c := completion{
		ID:      "chatcmpl-fake",
		Object:  "chat.completion",
		Model:   s.Model,
		Choices: []completionChoice{{Message: completionMessage{Role: "assistant", Content: s.Content}, FinishReason: s.FinishReason}},
	}
	if c.Model == "" {
		c.Model = DefaultResponseModel
	}
	if c.Choices[0].FinishReason == "" {
		c.Choices[0].FinishReason = "stop"
	}
	if s.Usage != nil {
		c.Usage = &completionUsage{
			PromptTokens:     s.Usage.PromptTokens,
			CompletionTokens: s.Usage.CompletionTokens,
			TotalTokens:      s.Usage.PromptTokens + s.Usage.CompletionTokens,
		}
	}
	b, err := json.Marshal(c)
	if err != nil {
		panic(err) // the completion type always marshals
	}
	return b
}

// Server is a Fake running on an httptest.Server.
type Server struct {
	*Fake
	*httptest.Server
}

// NewServer starts a Fake on a local httptest.Server. Call Close when done.
func NewServer() *Server {
	f := New()
	return &Server{Fake: f, Server: httptest.NewServer(f.Handler())}
}

// BaseURL returns the server URL with the /v1 path, as configured in WK_LLM_BASE_URL.
func (s *Server) BaseURL() string {
	return s.URL + "/v1"
}
