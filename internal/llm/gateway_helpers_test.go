package llm_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/llm/llmtest"
	"github.com/sudabon/whiteknight/internal/project"
)

// fakeProjects knows a fixed set of projects.
type fakeProjects map[uuid.UUID]bool

func (f fakeProjects) Get(_ context.Context, id uuid.UUID) (*project.Project, error) {
	if f[id] {
		return &project.Project{ID: id}, nil
	}
	return nil, project.ErrNotFound
}

// fakeMasker replaces fixed secrets and adds extra audit header names.
type fakeMasker struct {
	mu      sync.Mutex
	secrets []string
	names   []string
	err     error
}

func (m *fakeMasker) MaskSecrets(_ context.Context, _ uuid.UUID, texts []string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	out := make([]string, len(texts))
	for i, s := range texts {
		for _, secret := range m.secrets {
			s = strings.ReplaceAll(s, secret, "****")
		}
		out[i] = s
	}
	return out, nil
}

func (m *fakeMasker) IsSensitiveName(name string) bool {
	for _, n := range m.names {
		if strings.EqualFold(n, name) {
			return true
		}
	}
	return false
}

// memoryUsage records usage in memory.
type memoryUsage struct {
	mu      sync.Mutex
	records []llm.UsageRecord
}

func (m *memoryUsage) Insert(_ context.Context, rec llm.UsageRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records = append(m.records, rec)
	return nil
}

func (m *memoryUsage) all() []llm.UsageRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]llm.UsageRecord(nil), m.records...)
}

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func enabledConfig(t *testing.T, baseURL string) llm.Config {
	t.Helper()
	u, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := llm.DefaultConfig()
	cfg.Enabled = true
	cfg.BaseURL = u
	cfg.Model = "local-model"
	cfg.Timeout = 5 * time.Second
	return cfg
}

type harness struct {
	fake      *llmtest.Server
	projectID uuid.UUID
	masker    *fakeMasker
	usage     *memoryUsage
	logs      *syncBuffer
	gateway   llm.Gateway
}

// newHarness builds an enabled gateway against a fresh fake server with an
// in-memory usage recorder. mutate may adjust the configuration.
func newHarness(t *testing.T, mutate func(*llm.Config)) *harness {
	t.Helper()
	h := &harness{
		fake:      llmtest.NewServer(),
		projectID: uuid.New(),
		masker:    &fakeMasker{},
		usage:     &memoryUsage{},
		logs:      &syncBuffer{},
	}
	t.Cleanup(h.fake.Close)
	cfg := enabledConfig(t, h.fake.BaseURL())
	if mutate != nil {
		mutate(&cfg)
	}
	gw, err := llm.New(cfg, llm.Deps{
		Projects: fakeProjects{h.projectID: true},
		Masker:   h.masker,
		Usage:    h.usage,
		Logger:   slog.New(slog.NewJSONHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatalf("llm.New: %v", err)
	}
	h.gateway = gw
	return h
}

func (h *harness) request(stage llm.Stage, contents ...string) llm.Request {
	req := llm.Request{ProjectID: h.projectID, Stage: stage, Purpose: "test.purpose"}
	for _, c := range contents {
		req.Messages = append(req.Messages, llm.Message{Role: llm.RoleUser, Content: c})
	}
	return req
}

// sentBody decodes the body of the i-th request the fake received.
func sentBody(t *testing.T, fake *llmtest.Server, i int) map[string]any {
	t.Helper()
	reqs := fake.Requests()
	if len(reqs) <= i {
		t.Fatalf("fake received %d requests, want more than %d", len(reqs), i)
	}
	var body map[string]any
	if err := json.Unmarshal(reqs[i].Body, &body); err != nil {
		t.Fatalf("decode sent body %s: %v", reqs[i].Body, err)
	}
	return body
}

// sentContents returns the message contents of the i-th received request.
func sentContents(t *testing.T, fake *llmtest.Server, i int) []string {
	t.Helper()
	body := sentBody(t, fake, i)
	msgs, ok := body["messages"].([]any)
	if !ok {
		t.Fatalf("messages = %#v", body["messages"])
	}
	out := make([]string, 0, len(msgs))
	for _, m := range msgs {
		mm, _ := m.(map[string]any)
		s, _ := mm["content"].(string)
		out = append(out, s)
	}
	return out
}

func wantKind(t *testing.T, err error, sentinel error) {
	t.Helper()
	if !errors.Is(err, sentinel) {
		t.Fatalf("error = %v, want %v", err, sentinel)
	}
}
