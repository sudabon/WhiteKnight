package checktest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"sync"

	"github.com/sudabon/whiteknight/internal/checks"
)

// ErrNoScript is returned by FakeSender when no scripted response exists for a request's plan index.
var ErrNoScript = errors.New("checktest: no scripted response defined for plan index")

// ScriptedResponse defines the outcome FakeSender returns for a matched plan entry.
type ScriptedResponse struct {
	StatusCode int
	Header     http.Header
	Body       []byte
	Err        error
	// Handle, when non-nil, overrides the static response fields for custom test behavior.
	Handle func(ctx context.Context, req *http.Request) (*http.Response, error)
}

// RecordedSend captures one request received by FakeSender.
type RecordedSend struct {
	PlanIndex int
	HasPlan   bool
	AuthCtx   string
	Method    string
	URL       string
	Header    http.Header
	Body      []byte
}

// FakeSender is an offline, recording checks.Sender driven by plan-index scripts.
// It never opens network sockets.
type FakeSender struct {
	script map[int]ScriptedResponse

	mu       sync.Mutex
	recorded []RecordedSend
}

// NewFakeSender constructs a FakeSender that serves responses keyed by plan entry index.
func NewFakeSender(script map[int]ScriptedResponse) *FakeSender {
	cloned := make(map[int]ScriptedResponse, len(script))
	for k, v := range script {
		v.Header = v.Header.Clone()
		v.Body = slices.Clone(v.Body)
		cloned[k] = v
	}
	return &FakeSender{script: cloned}
}

// Do implements checks.Sender without touching the network.
func (f *FakeSender) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	var rec RecordedSend
	if req != nil {
		rec.PlanIndex, rec.HasPlan = checks.PlanIndexOf(req)
		rec.AuthCtx, _ = checks.AuthContextOf(req)
		rec.Method = req.Method
		if req.URL != nil {
			rec.URL = req.URL.String()
		}
		rec.Header = req.Header.Clone()
		if req.Body != nil && req.Body != http.NoBody {
			body, err := io.ReadAll(req.Body)
			_ = req.Body.Close()
			if err != nil {
				return nil, fmt.Errorf("checktest: read request body: %w", err)
			}
			rec.Body = body
			req = req.Clone(req.Context())
			req.Body = io.NopCloser(bytes.NewReader(slices.Clone(body)))
		}
	}

	f.mu.Lock()
	f.recorded = append(f.recorded, rec)
	f.mu.Unlock()

	if !rec.HasPlan {
		return nil, fmt.Errorf("%w: request is missing plan index", ErrNoScript)
	}
	entry, ok := f.script[rec.PlanIndex]
	if !ok {
		return nil, fmt.Errorf("%w: plan index %d", ErrNoScript, rec.PlanIndex)
	}
	if entry.Handle != nil {
		return entry.Handle(ctx, req)
	}
	if entry.Err != nil {
		return nil, entry.Err
	}

	status := entry.StatusCode
	if status == 0 {
		status = http.StatusOK
	}
	header := make(http.Header, len(entry.Header))
	maps.Copy(header, entry.Header.Clone())
	body := slices.Clone(entry.Body)
	return &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}, nil
}

// Calls returns the number of Do invocations observed by FakeSender.
func (f *FakeSender) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.recorded)
}

// Recorded returns a snapshot of all requests observed by FakeSender.
func (f *FakeSender) Recorded() []RecordedSend {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]RecordedSend, len(f.recorded))
	for i, r := range f.recorded {
		r.Header = r.Header.Clone()
		r.Body = slices.Clone(r.Body)
		out[i] = r
	}
	return out
}
