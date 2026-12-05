package llm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// meteringTimeout bounds the usage INSERT, which runs even after the caller cancels.
const meteringTimeout = 5 * time.Second

// UsageRecorder persists usage records; *UsageRepo satisfies it.
type UsageRecorder interface {
	Insert(ctx context.Context, rec UsageRecord) error
}

// Deps are the collaborators of an enabled gateway.
type Deps struct {
	// Projects checks that the request's project exists.
	Projects ProjectSource
	// Masker supplies registered project secrets and audit header names.
	Masker Masker
	// Usage persists one record per sent request.
	Usage UsageRecorder
	// Logger receives metadata-only call logs; nil discards them.
	Logger *slog.Logger
}

// New returns the gateway for cfg: a disabled gateway when cfg.Enabled is
// false (no network resources are created), otherwise the full pipeline.
func New(cfg Config, deps Deps) (Gateway, error) {
	if !cfg.Enabled {
		return Disabled(), nil
	}
	return newGateway(cfg, deps, nil)
}

// Disabled returns a gateway that fails every call with unavailable at once.
func Disabled() Gateway {
	return disabledGateway{}
}

type disabledGateway struct{}

func (disabledGateway) Complete(context.Context, Request) (Response, error) {
	return Response{}, newError(KindUnavailable, "the LLM is disabled ("+EnvEnabled+"=false)", nil)
}

type gateway struct {
	cfg      Config
	projects ProjectSource
	masker   Masker
	usage    UsageRecorder
	logger   *slog.Logger
	client   *client
	sem      chan struct{}
}

func newGateway(cfg Config, deps Deps, dial dialFunc) (*gateway, error) {
	switch {
	case deps.Projects == nil || deps.Masker == nil || deps.Usage == nil:
		return nil, errors.New("llm: Projects, Masker, and Usage are required")
	case cfg.BaseURL == nil || cfg.Model == "":
		return nil, fmt.Errorf("llm: %s and %s are required", EnvBaseURL, EnvModel)
	case cfg.Timeout <= 0 || cfg.MaxConcurrency <= 0 || cfg.MaxOutputTokens <= 0 || cfg.MaxPromptBytes <= 0:
		return nil, errors.New("llm: timeout, concurrency, output token, and prompt byte limits must be positive")
	case !cfg.MaxTokensParam.valid():
		return nil, fmt.Errorf("llm: %s must be %s or %s", EnvMaxTokensParam, ParamMaxTokens, ParamMaxCompletionTokens)
	}
	if _, err := parseBaseURL(cfg.BaseURL.String()); err != nil {
		return nil, err
	}
	logger := deps.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &gateway{
		cfg:      cfg,
		projects: deps.Projects,
		masker:   deps.Masker,
		usage:    deps.Usage,
		logger:   logger,
		client:   newClient(cfg, dial),
		sem:      make(chan struct{}, cfg.MaxConcurrency),
	}, nil
}

// CloseIdleConnections closes pooled connections to the LLM endpoint.
func (g *gateway) CloseIdleConnections() {
	g.client.closeIdleConnections()
}

// Complete runs the pipeline: validate, mask, check size, wait for a slot,
// send once, parse, meter, return. A result is returned only after its usage
// record is persisted.
func (g *gateway) Complete(ctx context.Context, req Request) (Response, error) {
	if err := validateShape(req); err != nil {
		return Response{}, err
	}
	if err := checkProject(ctx, g.projects, req.ProjectID); err != nil {
		return Response{}, err
	}
	msgs, err := maskMessages(ctx, g.masker, req.ProjectID, req.Messages)
	if err != nil {
		g.logger.LogAttrs(ctx, slog.LevelWarn, "llm_call_not_sent", callAttrs(req, KindMaskingFailed)...)
		return Response{}, newError(KindMaskingFailed, "secrets could not be masked; nothing was sent", err)
	}
	if size := promptBytes(msgs); size > g.cfg.MaxPromptBytes {
		return Response{}, newError(KindInvalidRequest,
			fmt.Sprintf("masked prompt is %d bytes, more than %s=%d", size, EnvMaxPromptBytes, g.cfg.MaxPromptBytes), nil)
	}
	body, err := g.client.encode(msgs, req.MaxOutputTokens, req.Temperature)
	if err != nil {
		return Response{}, newError(KindInvalidRequest, "request could not be encoded", nil)
	}

	if err := g.acquire(ctx); err != nil {
		return Response{}, err
	}
	res := g.client.send(ctx, body)
	<-g.sem

	usage := callUsage(res, msgs)
	rec := UsageRecord{
		ProjectID:     req.ProjectID,
		Stage:         req.Stage,
		Purpose:       req.Purpose,
		Model:         g.cfg.Model,
		ResponseModel: res.responseModel,
		InputTokens:   usage.InputTokens,
		OutputTokens:  usage.OutputTokens,
		TokenSource:   usage.Source,
		DurationMS:    res.duration.Milliseconds(),
		Outcome:       outcomeOf(res.err),
		HTTPStatus:    res.status,
	}
	if err := g.record(ctx, rec); err != nil {
		g.logger.LogAttrs(ctx, slog.LevelError, "llm usage record failed; result discarded",
			append(recordAttrs(rec), slog.String("error", err.Error()))...)
		return Response{}, newError(KindMeteringFailed, "usage could not be recorded; the result was discarded", err)
	}
	level := slog.LevelInfo
	if res.err != nil {
		level = slog.LevelWarn
	}
	g.logger.LogAttrs(ctx, level, "llm_call", recordAttrs(rec)...)

	if res.err != nil {
		return Response{}, res.err
	}
	return Response{
		Content:       res.content,
		FinishReason:  res.finishReason,
		ResponseModel: res.responseModel,
		Usage:         usage,
	}, nil
}

// acquire waits for a concurrency slot. Waiting is not metered; a caller that
// gives up while waiting gets canceled and nothing is sent.
func (g *gateway) acquire(ctx context.Context) error {
	canceled := func() error {
		return newError(KindCanceled, "call canceled before sending", ctx.Err())
	}
	if ctx.Err() != nil {
		return canceled()
	}
	select {
	case g.sem <- struct{}{}:
		if ctx.Err() != nil {
			<-g.sem
			return canceled()
		}
		return nil
	case <-ctx.Done():
		return canceled()
	}
}

// record persists rec even when the caller has canceled ctx.
func (g *gateway) record(ctx context.Context, rec UsageRecord) error {
	insertCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), meteringTimeout)
	defer cancel()
	return g.usage.Insert(insertCtx, rec)
}

// callUsage resolves token counts: reported values when valid; otherwise the
// estimate of the masked input and the received content for a success, and
// for a failure the input estimate only if the body was fully written, else 0,
// with 0 output.
func callUsage(res callResult, msgs []Message) Usage {
	if res.err == nil {
		return resolveUsage(res.promptTokens, res.completionTokens,
			func() int64 { return estimateInput(msgs) },
			func() int64 { return estimateText(res.content) })
	}
	return resolveUsage(res.promptTokens, res.completionTokens,
		func() int64 {
			if res.wrote {
				return estimateInput(msgs)
			}
			return 0
		},
		func() int64 { return 0 })
}

func outcomeOf(err *Error) Outcome {
	if err == nil {
		return OutcomeSuccess
	}
	switch err.Kind {
	case KindTimeout:
		return OutcomeTimeout
	case KindInvalidResponse:
		return OutcomeInvalidResponse
	case KindCanceled:
		return OutcomeCanceled
	default:
		return OutcomeUpstreamError
	}
}

// recordAttrs are the only fields logged for a sent call: no content, no key.
func recordAttrs(rec UsageRecord) []slog.Attr {
	return []slog.Attr{
		slog.String("project_id", rec.ProjectID.String()),
		slog.String("stage", string(rec.Stage)),
		slog.String("purpose", rec.Purpose),
		slog.String("outcome", string(rec.Outcome)),
		slog.Int64("duration_ms", rec.DurationMS),
		slog.Int64("input_tokens", rec.InputTokens),
		slog.Int64("output_tokens", rec.OutputTokens),
		slog.String("token_source", string(rec.TokenSource)),
		slog.Int("http_status", rec.HTTPStatus),
	}
}

func callAttrs(req Request, kind Kind) []slog.Attr {
	return []slog.Attr{
		slog.String("project_id", req.ProjectID.String()),
		slog.String("stage", string(req.Stage)),
		slog.String("purpose", req.Purpose),
		slog.String("outcome", string(kind)),
	}
}
