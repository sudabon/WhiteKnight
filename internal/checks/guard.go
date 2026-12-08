package checks

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

type (
	planIndexKey     struct{}
	planIndexSlotKey struct{}
)

type planIndexSlot struct {
	index   int
	matched bool
}

// PlanIndexOf returns the matched plan entry index attached by the plan guard.
func PlanIndexOf(req *http.Request) (int, bool) {
	if req == nil {
		return 0, false
	}
	idx, ok := req.Context().Value(planIndexKey{}).(int)
	return idx, ok
}

// OnRejectFunc is invoked synchronously when the plan guard rejects an unplanned send.
type OnRejectFunc func(ctx context.Context, req *http.Request, err error)

type requestSignature struct {
	authCtx string
	method  string
	url     string
	headers []canonicalHeader
	body    string
}

func (a requestSignature) equal(b requestSignature) bool {
	return a.authCtx == b.authCtx &&
		a.method == b.method &&
		a.url == b.url &&
		a.body == b.body &&
		slices.Equal(a.headers, b.headers)
}

type planGuard struct {
	verifyCtx    context.Context
	next         Sender
	onReject     OnRejectFunc
	maxBodyBytes int

	mu         sync.Mutex
	entries    []requestSignature
	used       []bool
	violations []string
}

func newPlanGuard(verifyCtx context.Context, plan []PlannedRequest, next Sender, onReject OnRejectFunc, maxBodyBytes int) (*planGuard, error) {
	if maxBodyBytes <= 0 {
		maxBodyBytes = DefaultLimits().MaxPlanBodyBytes
	}
	entries := make([]requestSignature, 0, len(plan))
	maxPlannedBody := maxBodyBytes
	for i, pr := range plan {
		canon, err := canonicalizeRequest(pr)
		if err != nil {
			return nil, fmt.Errorf("plan request %d: %w", i, err)
		}
		if len(pr.Body) > maxPlannedBody {
			maxPlannedBody = len(pr.Body)
		}
		entries = append(entries, requestSignature{
			authCtx: canon.AuthCtx,
			method:  canon.Method,
			url:     canon.URL,
			headers: canon.Headers,
			body:    canon.Body,
		})
	}
	return &planGuard{
		verifyCtx:    verifyCtx,
		next:         next,
		onReject:     onReject,
		maxBodyBytes: maxPlannedBody,
		entries:      entries,
		used:         make([]bool, len(entries)),
	}, nil
}

func (g *planGuard) Violations() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.violations)
}

func (g *planGuard) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	if err := g.cancelledErr(ctx, req); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, g.reject(ctx, nil, "request is nil")
	}

	sig, body, sigErr := canonicalizeHTTPRequest(req, g.maxBodyBytes)
	if sigErr != nil {
		return nil, g.reject(ctx, req, sigErr.Error())
	}

	matchedIdx := -1
	alreadyUsed := false

	g.mu.Lock()
	for i, entry := range g.entries {
		if !entry.equal(sig) {
			continue
		}
		if g.used[i] {
			alreadyUsed = true
			continue
		}
		g.used[i] = true
		matchedIdx = i
		break
	}
	if matchedIdx == -1 {
		reason := "no matching unused plan entry"
		if alreadyUsed {
			reason = "matching plan entry has already been used"
		}
		rejectErr := fmt.Errorf("%w: %s", ErrNotPlanned, reason)
		g.violations = append(g.violations, rejectErr.Error())
		g.mu.Unlock()
		if g.onReject != nil {
			g.onReject(ctx, req, rejectErr)
		}
		return nil, rejectErr
	}
	g.mu.Unlock()

	if ctx != nil {
		if slot, ok := ctx.Value(planIndexSlotKey{}).(*planIndexSlot); ok && slot != nil {
			slot.index = matchedIdx
			slot.matched = true
		}
	}

	outReqCtx := context.WithValue(req.Context(), planIndexKey{}, matchedIdx)
	outReq := cloneRequestWithBody(req, outReqCtx, body)

	callCtx := ctx
	if callCtx == nil {
		callCtx = context.Background()
	}
	var cancel context.CancelFunc
	var stop func() bool
	if g.verifyCtx != nil && g.verifyCtx != callCtx {
		callCtx, cancel = context.WithCancel(callCtx)
		stop = context.AfterFunc(g.verifyCtx, cancel)
		defer func() {
			stop()
			cancel()
		}()
	}
	return g.next.Do(callCtx, outReq)
}

func (g *planGuard) cancelledErr(ctx context.Context, req *http.Request) error {
	if g.verifyCtx != nil {
		if err := g.verifyCtx.Err(); err != nil {
			return err
		}
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if req != nil {
		if err := req.Context().Err(); err != nil {
			return err
		}
	}
	return nil
}

func (g *planGuard) reject(ctx context.Context, req *http.Request, reason string) error {
	rejectErr := fmt.Errorf("%w: %s", ErrNotPlanned, reason)
	g.mu.Lock()
	g.violations = append(g.violations, rejectErr.Error())
	g.mu.Unlock()
	if g.onReject != nil {
		g.onReject(ctx, req, rejectErr)
	}
	return rejectErr
}

func canonicalizeHTTPRequest(req *http.Request, maxBodyBytes int) (requestSignature, []byte, error) {
	authCtx, ok := AuthContextOf(req)
	if !ok {
		return requestSignature{}, nil, errors.New("missing auth context")
	}
	method, err := canonicalMethod(req.Method)
	if err != nil {
		return requestSignature{}, nil, err
	}
	if req.URL == nil {
		return requestSignature{}, nil, errors.New("missing URL")
	}
	target, err := canonicalURL(req.URL.String())
	if err != nil {
		return requestSignature{}, nil, err
	}
	if req.Host != "" {
		hostTarget, hostErr := canonicalURL(target.Scheme + "://" + req.Host + "/")
		if hostErr != nil || hostTarget.Host != target.Host {
			return requestSignature{}, nil, errors.New("request Host does not match URL host")
		}
	}
	headers, err := canonicalHTTPHeaders(req.Header)
	if err != nil {
		return requestSignature{}, nil, err
	}
	var body []byte
	if req.Body != nil && req.Body != http.NoBody {
		limit := int64(maxBodyBytes) + 1
		var readErr error
		body, readErr = io.ReadAll(io.LimitReader(req.Body, limit))
		_ = req.Body.Close()
		if readErr != nil {
			return requestSignature{}, nil, fmt.Errorf("read request body: %w", readErr)
		}
		if len(body) > maxBodyBytes {
			return requestSignature{}, nil, errors.New("request body exceeds planned limit")
		}
	}
	return requestSignature{
		authCtx: authCtx,
		method:  method,
		url:     target.String(),
		headers: headers,
		body:    base64.StdEncoding.EncodeToString(body),
	}, body, nil
}

func canonicalHTTPHeaders(header http.Header) ([]canonicalHeader, error) {
	ordered := make([]canonicalHeader, 0, len(header))
	for name, values := range header {
		if !httpToken.MatchString(name) {
			return nil, errors.New("invalid HTTP header name")
		}
		if len(values) != 1 {
			return nil, fmt.Errorf("header %q must have exactly one value", name)
		}
		canonName := textproto.CanonicalMIMEHeaderKey(name)
		value := values[0]
		if !utf8.ValidString(value) || strings.ContainsFunc(value, func(r rune) bool { return r < 0x20 && r != '\t' || r == 0x7f }) {
			return nil, fmt.Errorf("invalid HTTP header value for %q", canonName)
		}
		if strings.Contains(value, authMarker) {
			return nil, fmt.Errorf("header %q contains reserved authentication marker", canonName)
		}
		ordered = append(ordered, canonicalHeader{Name: canonName, Value: value})
	}
	slices.SortFunc(ordered, func(a, b canonicalHeader) int { return strings.Compare(a.Name, b.Name) })
	for i := 1; i < len(ordered); i++ {
		if ordered[i].Name == ordered[i-1].Name {
			return nil, fmt.Errorf("duplicate HTTP header %q", ordered[i].Name)
		}
	}
	return ordered, nil
}

func cloneRequestWithBody(req *http.Request, ctx context.Context, body []byte) *http.Request {
	cloned := req.Clone(ctx)
	bodyCopy := slices.Clone(body)
	if len(bodyCopy) == 0 {
		cloned.Body = http.NoBody
		cloned.ContentLength = 0
		cloned.GetBody = func() (io.ReadCloser, error) { return http.NoBody, nil }
	} else {
		cloned.Body = io.NopCloser(bytes.NewReader(bodyCopy))
		cloned.ContentLength = int64(len(bodyCopy))
		cloned.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(bodyCopy)), nil
		}
	}
	return cloned
}
