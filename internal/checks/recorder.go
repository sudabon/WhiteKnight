package checks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"
)

type recordedBody struct {
	*bytes.Reader
	truncated bool
}

func (b *recordedBody) Close() error { return nil }

// BodyTruncated reports whether resp's body was truncated at the recorder's response size limit.
func BodyTruncated(resp *http.Response) bool {
	if resp == nil || resp.Body == nil {
		return false
	}
	rb, ok := resp.Body.(*recordedBody)
	return ok && rb.truncated
}

type exchangeRecorder struct {
	next             Sender
	maxReqBodyBytes  int
	maxRespBodyBytes int

	mu        sync.Mutex
	exchanges []*HTTPExchange
}

func newExchangeRecorder(next Sender, limits Limits) *exchangeRecorder {
	defaults := DefaultLimits()
	maxReq := limits.MaxPlanBodyBytes
	if maxReq <= 0 {
		maxReq = defaults.MaxPlanBodyBytes
	}
	maxResp := limits.MaxResponseBodyBytes
	if maxResp <= 0 {
		maxResp = defaults.MaxResponseBodyBytes
	}
	return &exchangeRecorder{
		next:             next,
		maxReqBodyBytes:  maxReq,
		maxRespBodyBytes: maxResp,
	}
}

func (r *exchangeRecorder) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	var (
		authCtx    string
		method     string
		rawURL     string
		reqHeaders http.Header
		reqBody    []byte
		bodyErr    error
		nextReq    *http.Request
	)

	if req != nil {
		authCtx, _ = AuthContextOf(req)
		method = req.Method
		if req.URL != nil {
			rawURL = req.URL.String()
		}
		reqHeaders = req.Header.Clone()
		if req.Body != nil && req.Body != http.NoBody {
			limit := int64(r.maxReqBodyBytes) + 1
			reqBody, bodyErr = io.ReadAll(io.LimitReader(req.Body, limit))
			_ = req.Body.Close()
		}
		if bodyErr == nil {
			nextReq = cloneRequestWithBody(req, req.Context(), reqBody)
		}
	}

	recordedReqBody := reqBody
	if len(recordedReqBody) > r.maxReqBodyBytes {
		recordedReqBody = recordedReqBody[:r.maxReqBodyBytes]
	}

	startedAt := time.Now()
	entry := &HTTPExchange{
		AuthCtx:        authCtx,
		Method:         method,
		URL:            rawURL,
		RequestHeaders: reqHeaders,
		RequestBody:    slices.Clone(recordedReqBody),
		StartedAt:      startedAt,
	}

	r.mu.Lock()
	entry.Sequence = len(r.exchanges) + 1
	r.exchanges = append(r.exchanges, entry)
	r.mu.Unlock()

	if bodyErr != nil {
		readErr := fmt.Errorf("read request body: %w", bodyErr)
		r.mu.Lock()
		entry.Error = readErr.Error()
		entry.Err = readErr
		entry.Duration = time.Since(startedAt)
		r.mu.Unlock()
		return nil, readErr
	}

	slot := &planIndexSlot{}
	callCtx := ctx
	if callCtx == nil {
		callCtx = context.Background()
	}
	callCtx = context.WithValue(callCtx, planIndexSlotKey{}, slot)

	resp, err := r.next.Do(callCtx, nextReq)

	resolvePlanIndex := func() *int {
		if slot.matched {
			idx := slot.index
			return &idx
		}
		if idx, ok := PlanIndexOf(req); ok {
			return &idx
		}
		return nil
	}

	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		duration := time.Since(startedAt)
		r.mu.Lock()
		entry.PlanIndex = resolvePlanIndex()
		entry.Error = err.Error()
		entry.Err = err
		entry.Duration = duration
		r.mu.Unlock()
		return nil, err
	}

	if resp == nil {
		nilErr := errors.New("sender returned nil response")
		duration := time.Since(startedAt)
		r.mu.Lock()
		entry.PlanIndex = resolvePlanIndex()
		entry.Error = nilErr.Error()
		entry.Err = nilErr
		entry.Duration = duration
		r.mu.Unlock()
		return nil, nilErr
	}

	var respBody []byte
	var readErr error
	if resp.Body != nil {
		limit := int64(r.maxRespBodyBytes) + 1
		respBody, readErr = io.ReadAll(io.LimitReader(resp.Body, limit))
		_ = resp.Body.Close()
	}
	duration := time.Since(startedAt)

	if readErr != nil {
		r.mu.Lock()
		entry.PlanIndex = resolvePlanIndex()
		entry.StatusCode = resp.StatusCode
		entry.ResponseHeaders = resp.Header.Clone()
		entry.Error = readErr.Error()
		entry.Err = readErr
		entry.Duration = duration
		r.mu.Unlock()
		return nil, readErr
	}

	truncated := len(respBody) > r.maxRespBodyBytes
	if truncated {
		respBody = respBody[:r.maxRespBodyBytes]
	}

	respHeaders := resp.Header.Clone()
	r.mu.Lock()
	entry.PlanIndex = resolvePlanIndex()
	entry.StatusCode = resp.StatusCode
	entry.ResponseHeaders = respHeaders
	entry.ResponseBody = slices.Clone(respBody)
	entry.ResponseTruncated = truncated
	entry.Duration = duration
	r.mu.Unlock()

	resp.Body = &recordedBody{
		Reader:    bytes.NewReader(slices.Clone(respBody)),
		truncated: truncated,
	}
	resp.ContentLength = int64(len(respBody))
	return resp, nil
}

func (r *exchangeRecorder) Exchanges() []HTTPExchange {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]HTTPExchange, len(r.exchanges))
	for i, ex := range r.exchanges {
		copied := *ex
		if ex.PlanIndex != nil {
			idx := *ex.PlanIndex
			copied.PlanIndex = &idx
		}
		copied.RequestHeaders = ex.RequestHeaders.Clone()
		copied.RequestBody = slices.Clone(ex.RequestBody)
		copied.ResponseHeaders = ex.ResponseHeaders.Clone()
		copied.ResponseBody = slices.Clone(ex.ResponseBody)
		out[i] = copied
	}
	return out
}
