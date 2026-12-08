package llm

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
)

const (
	maxResponseBytes      = 4 << 20
	maxResponseModelRunes = 200
)

// chatRequest is the complete request body. It deliberately has no tools,
// functions, or response_format fields: the LLM can only return text.
type chatRequest struct {
	Model               string        `json:"model"`
	Messages            []chatMessage `json:"messages"`
	MaxTokens           *int          `json:"max_tokens,omitempty"`
	MaxCompletionTokens *int          `json:"max_completion_tokens,omitempty"`
	Temperature         *float64      `json:"temperature,omitempty"`
	Stream              bool          `json:"stream"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Model   json.RawMessage `json:"model"`
	Choices []struct {
		Message *struct {
			Content json.RawMessage `json:"content"`
		} `json:"message"`
		FinishReason json.RawMessage `json:"finish_reason"`
	} `json:"choices"`
}

type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// client sends Chat Completions requests to the one endpoint fixed at
// construction. It ignores proxy environment variables, never follows
// redirects, and never resends a request.
type client struct {
	endpoint        string
	model           string
	apiKey          APIKey
	maxTokensParam  MaxTokensParam
	maxOutputTokens int
	timeout         time.Duration
	transport       *http.Transport
	http            *http.Client
}

func newClient(cfg Config, dial dialFunc) *client {
	if dial == nil {
		dial = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}
	transport := &http.Transport{
		Proxy:                 nil, // never use HTTP_PROXY / HTTPS_PROXY
		DialContext:           dial,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   min(cfg.MaxConcurrency, 16),
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	return &client{
		endpoint:        cfg.BaseURL.JoinPath("chat", "completions").String(),
		model:           cfg.Model,
		apiKey:          cfg.APIKey,
		maxTokensParam:  cfg.MaxTokensParam,
		maxOutputTokens: cfg.MaxOutputTokens,
		timeout:         cfg.Timeout,
		transport:       transport,
		http: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// encode builds the request body. The output limit is the smaller of the
// caller's value (0 = none) and the configured maximum.
func (c *client) encode(msgs []Message, requestedMax int, temperature *float64) ([]byte, error) {
	limit := c.maxOutputTokens
	if requestedMax > 0 && requestedMax < limit {
		limit = requestedMax
	}
	body := chatRequest{Model: c.model, Messages: make([]chatMessage, len(msgs)), Temperature: temperature}
	for i, m := range msgs {
		body.Messages[i] = chatMessage{Role: string(m.Role), Content: m.Content}
	}
	if c.maxTokensParam == ParamMaxCompletionTokens {
		body.MaxCompletionTokens = &limit
	} else {
		body.MaxTokens = &limit
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(body); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// callResult is the outcome of one HTTP exchange.
type callResult struct {
	status           int // 0 when no response was received
	content          string
	finishReason     string
	responseModel    string
	promptTokens     *int64 // valid reported usage, nil when missing
	completionTokens *int64
	wrote            bool // the request body was completely written
	duration         time.Duration
	err              *Error
}

// send performs exactly one POST to the endpoint within the configured timeout.
func (c *client) send(ctx context.Context, body []byte) (res callResult) {
	var wrote atomic.Bool
	sendCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	trace := &httptrace.ClientTrace{
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				wrote.Store(true)
			}
		},
	}
	start := time.Now()
	defer func() {
		res.duration = time.Since(start)
		res.wrote = wrote.Load()
	}()

	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(sendCtx, trace), http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		res.err = newError(KindUpstreamError, "request could not be built", err)
		return res
	}
	req.GetBody = nil // the transport must never replay the body
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.apiKey.IsSet() {
		req.Header.Set("Authorization", "Bearer "+c.apiKey.Reveal())
	}

	resp, err := c.http.Do(req)
	if err != nil {
		res.err = classifyFailure(ctx, sendCtx, err)
		return res
	}
	defer func() { _ = resp.Body.Close() }()
	res.status = resp.StatusCode

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		res.err = classifyFailure(ctx, sendCtx, err)
		return res
	}
	if len(data) > maxResponseBytes {
		res.err = newError(KindInvalidResponse, "response body exceeds 4 MiB", nil)
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			res.err = upstreamStatusError(resp.StatusCode)
		}
		return res
	}
	res.promptTokens, res.completionTokens = extractUsage(data)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		res.err = upstreamStatusError(resp.StatusCode)
		return res
	}
	res.content, res.finishReason, res.responseModel, res.err = parseCompletion(data)
	return res
}

func (c *client) closeIdleConnections() {
	c.transport.CloseIdleConnections()
}

// classifyFailure maps a transport or read error: the caller's cancellation
// first, then the gateway timeout, else an upstream failure.
func classifyFailure(parent, sendCtx context.Context, cause error) *Error {
	switch {
	case parent.Err() != nil:
		return newError(KindCanceled, "call canceled by the caller", parent.Err())
	case errors.Is(sendCtx.Err(), context.DeadlineExceeded):
		return newError(KindTimeout, "no complete response within the configured timeout", nil)
	default:
		return newError(KindUpstreamError, "request to the LLM endpoint failed", cause)
	}
}

func upstreamStatusError(status int) *Error {
	if status >= 300 && status <= 399 {
		return newError(KindUpstreamError, fmt.Sprintf("LLM endpoint answered with a redirect (HTTP %d); redirects are not followed", status), nil)
	}
	return newError(KindUpstreamError, fmt.Sprintf("LLM endpoint answered HTTP %d", status), nil)
}

// parseCompletion extracts the first choice. The response body never appears in errors.
func parseCompletion(data []byte) (content, finishReason, model string, failure *Error) {
	var r chatResponse
	if err := json.Unmarshal(data, &r); err != nil {
		return "", "", "", newError(KindInvalidResponse, "response is not a chat completion JSON object", nil)
	}
	if len(r.Choices) == 0 {
		return "", "", "", newError(KindInvalidResponse, "response has no choices", nil)
	}
	choice := r.Choices[0]
	raw := []byte(nil)
	if choice.Message != nil {
		raw = bytes.TrimSpace(choice.Message.Content)
	}
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &content) != nil {
		return "", "", "", newError(KindInvalidResponse, "first choice content is not a string", nil)
	}
	return content, jsonString(choice.FinishReason), sanitizeLabel(jsonString(r.Model)), nil
}

// extractUsage returns the reported token counts that are non-negative integers.
func extractUsage(data []byte) (promptTokens, completionTokens *int64) {
	var r struct {
		Usage *struct {
			PromptTokens     json.RawMessage `json:"prompt_tokens"`
			CompletionTokens json.RawMessage `json:"completion_tokens"`
		} `json:"usage"`
	}
	if json.Unmarshal(data, &r) != nil || r.Usage == nil {
		return nil, nil
	}
	return tokenCount(r.Usage.PromptTokens), tokenCount(r.Usage.CompletionTokens)
}

func tokenCount(raw json.RawMessage) *int64 {
	n, err := strconv.ParseInt(string(bytes.TrimSpace(raw)), 10, 64)
	if err != nil || n < 0 {
		return nil
	}
	return &n
}

func jsonString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

// sanitizeLabel keeps a server-provided label storable: valid UTF-8 without
// control characters, at most maxResponseModelRunes runes.
func sanitizeLabel(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if r := []rune(s); len(r) > maxResponseModelRunes {
		s = string(r[:maxResponseModelRunes])
	}
	return s
}
