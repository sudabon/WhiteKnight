package llm_test

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/llm"
)

func TestValidateRequest(t *testing.T) {
	h := newHarness(t, nil)
	valid := func() llm.Request { return h.request(llm.StageInvestigating, "hello") }
	nan := math.NaN()

	cases := []struct {
		name   string
		mutate func(*llm.Request)
	}{
		{"undefined stage planning", func(r *llm.Request) { r.Stage = "planning" }},
		{"empty stage", func(r *llm.Request) { r.Stage = "" }},
		{"purpose with uppercase", func(r *llm.Request) { r.Purpose = "Normalize.auth" }},
		{"purpose starting with digit", func(r *llm.Request) { r.Purpose = "1normalize" }},
		{"purpose with space", func(r *llm.Request) { r.Purpose = "normalize auth" }},
		{"empty purpose", func(r *llm.Request) { r.Purpose = "" }},
		{"purpose longer than 64", func(r *llm.Request) { r.Purpose = "a" + strings.Repeat("b", 64) }},
		{"no messages", func(r *llm.Request) { r.Messages = nil }},
		{"empty message list", func(r *llm.Request) { r.Messages = []llm.Message{} }},
		{"undefined role", func(r *llm.Request) { r.Messages[0].Role = "tool" }},
		{"empty role", func(r *llm.Request) { r.Messages[0].Role = "" }},
		{"unknown project", func(r *llm.Request) { r.ProjectID = uuid.New() }},
		{"nil project", func(r *llm.Request) { r.ProjectID = uuid.Nil }},
		{"negative output limit", func(r *llm.Request) { r.MaxOutputTokens = -1 }},
		{"NaN temperature", func(r *llm.Request) { r.Temperature = &nan }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := valid()
			tc.mutate(&req)
			resp, err := h.gateway.Complete(context.Background(), req)
			wantKind(t, err, llm.ErrInvalidRequest)
			if resp.Content != "" {
				t.Errorf("content = %q on failure", resp.Content)
			}
		})
	}
	if n := h.fake.RequestCount(); n != 0 {
		t.Fatalf("fake received %d requests for invalid calls, want 0", n)
	}
	if n := len(h.usage.all()); n != 0 {
		t.Fatalf("usage records = %d for invalid calls, want 0", n)
	}

	// Boundary values are accepted.
	for _, purpose := range []string{"normalize.auth_inference", "a", "a" + strings.Repeat("b", 63), "report.fix-guidance_2"} {
		req := valid()
		req.Purpose = purpose
		req.Messages = append(req.Messages, llm.Message{Role: llm.RoleSystem, Content: "s"}, llm.Message{Role: llm.RoleAssistant, Content: ""})
		if _, err := h.gateway.Complete(context.Background(), req); err != nil {
			t.Errorf("purpose %q: %v", purpose, err)
		}
	}
	for _, stage := range llm.Stages() {
		if _, err := h.gateway.Complete(context.Background(), h.request(stage, "x")); err != nil {
			t.Errorf("stage %s: %v", stage, err)
		}
	}
}

func TestErrorKinds(t *testing.T) {
	sentinels := map[llm.Kind]error{
		llm.KindUnavailable:     llm.ErrUnavailable,
		llm.KindInvalidRequest:  llm.ErrInvalidRequest,
		llm.KindMaskingFailed:   llm.ErrMaskingFailed,
		llm.KindTimeout:         llm.ErrTimeout,
		llm.KindUpstreamError:   llm.ErrUpstreamError,
		llm.KindInvalidResponse: llm.ErrInvalidResponse,
		llm.KindCanceled:        llm.ErrCanceled,
		llm.KindMeteringFailed:  llm.ErrMeteringFailed,
	}
	cause := errors.New("cause")
	for kind := range sentinels {
		err := error(&llm.Error{Kind: kind, Message: "m", Err: cause})
		wrapped := errors.Join(errors.New("outer"), err)
		for otherKind, other := range sentinels {
			if got := errors.Is(wrapped, other); got != (otherKind == kind) {
				t.Errorf("errors.Is(%s, %s) = %v", kind, otherKind, got)
			}
		}
		if !errors.Is(err, cause) {
			t.Errorf("%s does not unwrap its cause", kind)
		}
		if llm.KindOf(wrapped) != kind {
			t.Errorf("KindOf = %q, want %q", llm.KindOf(wrapped), kind)
		}
		if !strings.Contains(err.Error(), string(kind)) {
			t.Errorf("Error() = %q does not name %s", err, kind)
		}
	}
	if llm.KindOf(errors.New("plain")) != "" {
		t.Error("KindOf(plain error) must be empty")
	}
}
