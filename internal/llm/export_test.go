package llm

import (
	"context"
	"net"
)

// Test hooks for package llm_test.

// DialFunc dials a connection for the gateway's HTTP client.
type DialFunc = func(ctx context.Context, network, address string) (net.Conn, error)

// NewGatewayWithDial builds an enabled gateway whose connections are made by dial.
func NewGatewayWithDial(cfg Config, deps Deps, dial DialFunc) (Gateway, error) {
	return newGateway(cfg, deps, dial)
}

// ClientResult exposes callResult.
type ClientResult struct {
	Status           int
	Content          string
	FinishReason     string
	ResponseModel    string
	PromptTokens     *int64
	CompletionTokens *int64
	Wrote            bool
	Err              error
}

// ClientSend encodes msgs and sends them once with a client built from cfg.
func ClientSend(ctx context.Context, cfg Config, dial DialFunc, msgs []Message, requestedMax int, temperature *float64) ClientResult {
	c := newClient(cfg, dial)
	defer c.closeIdleConnections()
	body, err := c.encode(msgs, requestedMax, temperature)
	if err != nil {
		return ClientResult{Err: err}
	}
	res := c.send(ctx, body)
	out := ClientResult{
		Status:           res.status,
		Content:          res.content,
		FinishReason:     res.finishReason,
		ResponseModel:    res.responseModel,
		PromptTokens:     res.promptTokens,
		CompletionTokens: res.completionTokens,
		Wrote:            res.wrote,
	}
	if res.err != nil {
		out.Err = res.err
	}
	return out
}

var (
	EstimateText  = estimateText
	EstimateInput = estimateInput
	ResolveUsage  = resolveUsage
)
