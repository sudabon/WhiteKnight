package llm_test

import (
	"context"
	"testing"
	"time"

	"github.com/sudabon/whiteknight/internal/llm"
)

func TestDisabledGateway(t *testing.T) {
	pool := newPool(t)
	projectID := seedProject(t, pool)
	fake := newFake(t)

	// A disabled configuration keeps a base URL and model, but nothing may be sent.
	cfg := enabledConfig(t, fake.BaseURL())
	cfg.Enabled = false
	gw, err := llm.New(cfg, llm.Deps{}) // a disabled gateway needs no collaborators
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Even with collaborators, the disabled gateway must not use them.
	withDeps, err := llm.New(cfg, llm.Deps{
		Projects: fakeProjects{projectID: true},
		Masker:   &fakeMasker{},
		Usage:    llm.NewUsageRepo(pool),
	})
	if err != nil {
		t.Fatalf("New with deps: %v", err)
	}

	for _, g := range []llm.Gateway{gw, withDeps, llm.Disabled()} {
		for _, stage := range llm.Stages() {
			start := time.Now()
			resp, err := g.Complete(context.Background(), llm.Request{
				ProjectID: projectID, Stage: stage, Purpose: "test.disabled",
				Messages: []llm.Message{{Role: llm.RoleUser, Content: "hello"}},
			})
			wantKind(t, err, llm.ErrUnavailable)
			if llm.KindOf(err) != llm.KindUnavailable {
				t.Errorf("KindOf = %q", llm.KindOf(err))
			}
			if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
				t.Errorf("unavailable took %s, want immediate", elapsed)
			}
			if resp != (llm.Response{}) {
				t.Errorf("response = %+v", resp)
			}
		}
	}
	if n := fake.RequestCount(); n != 0 {
		t.Errorf("fake received %d requests, want 0", n)
	}
	if n := countUsageRecords(t, pool); n != 0 {
		t.Errorf("usage records = %d, want 0", n)
	}
}
