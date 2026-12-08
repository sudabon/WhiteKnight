// Package llmadapter connects the normalizer's authorization inference to the
// LLM gateway, which masks, meters and classifies every call. It lives apart
// from internal/normalize so the normalizer itself depends on no network code.
package llmadapter

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/llm"
	"github.com/sudabon/whiteknight/internal/normalize"
)

var errInvalidProjectID = errors.New("llmadapter: the project ID is not a UUID")

// Adapter implements normalize.AuthLLM with an llm.Gateway.
type Adapter struct {
	gateway llm.Gateway
	enabled bool
}

var _ normalize.AuthLLM = (*Adapter)(nil)

// New returns an adapter for gateway. It is available only when cfg enables
// the LLM, so the normalizer does not call a disabled gateway.
func New(gateway llm.Gateway, cfg llm.Config) *Adapter {
	return &Adapter{gateway: gateway, enabled: cfg.Enabled && gateway != nil}
}

// Available reports whether the LLM is enabled.
func (a *Adapter) Available() bool {
	return a != nil && a.enabled
}

// Complete sends messages through the gateway for the project, accounting the
// tokens to stage and purpose.
func (a *Adapter) Complete(ctx context.Context, projectID, stage, purpose string, messages []normalize.LLMMessage, maxOutputTokens int) (string, error) {
	id, err := uuid.Parse(projectID)
	if err != nil {
		return "", errInvalidProjectID
	}
	req := llm.Request{ProjectID: id, Stage: llm.Stage(stage), Purpose: purpose, MaxOutputTokens: maxOutputTokens}
	for _, m := range messages {
		req.Messages = append(req.Messages, llm.Message{Role: llm.Role(m.Role), Content: m.Content})
	}
	resp, err := a.gateway.Complete(ctx, req)
	if err != nil {
		return "", err
	}
	return resp.Content, nil
}

// FailureKind returns the gateway's classification of err (for example
// unavailable, timeout or canceled), or "" for an unclassified error.
func (a *Adapter) FailureKind(err error) string {
	if errors.Is(err, errInvalidProjectID) {
		return string(llm.KindInvalidRequest)
	}
	return string(llm.KindOf(err))
}
