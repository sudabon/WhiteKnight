package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/audit"
	"github.com/sudabon/whiteknight/internal/mask"
)

const (
	maxRetryAfter  = 5 * time.Second
	baseBackoff    = 200 * time.Millisecond
	recordTimeout  = 10 * time.Second
	defaultPortSSL = "443"
	defaultPort    = "80"
)

type followKey struct{}

type noRetryKey struct{}

// WithFollowRedirects makes the Sender follow redirects for requests sent with
// the returned context, re-checking and auditing every hop. maxHops <= 0 uses
// the configured default.
func WithFollowRedirects(ctx context.Context, maxHops int) context.Context {
	return context.WithValue(ctx, followKey{}, maxHops)
}

// WithNoRetry disables retries for requests sent with the returned context
// (for example timing measurements).
func WithNoRetry(ctx context.Context) context.Context {
	return context.WithValue(ctx, noRetryKey{}, true)
}

// capturedBody is the buffered response body returned to callers. It carries
// the audit exchange ID and capture metadata.
type capturedBody struct {
	*bytes.Reader
	exchangeID uuid.UUID
	truncated  bool
	timing     time.Duration
}

func (*capturedBody) Close() error { return nil }

func bodyOf(resp *http.Response) (*capturedBody, bool) {
	if resp == nil {
		return nil, false
	}
	b, ok := resp.Body.(*capturedBody)
	return b, ok
}

// ExchangeID returns the ID of the http_exchange audit event of resp.
func ExchangeID(resp *http.Response) (uuid.UUID, bool) {
	b, ok := bodyOf(resp)
	if !ok {
		return uuid.Nil, false
	}
	return b.exchangeID, true
}

// BodyTruncated reports whether resp's body was cut at the capture limit.
func BodyTruncated(resp *http.Response) bool {
	b, ok := bodyOf(resp)
	return ok && b.truncated
}

// Timing returns the time from starting the connection/request to receiving
// the whole body, excluding rate-limit and concurrency waits.
func Timing(resp *http.Response) time.Duration {
	b, ok := bodyOf(resp)
	if !ok {
		return 0
	}
	return b.timing
}

type projectSender struct {
	gate      *Gate
	projectID uuid.UUID
	scope     Scope
	limits    *projectLimits
	timeout   time.Duration
}

// hopRequest is the buffered request of one redirect hop.
type hopRequest struct {
	method string
	url    *url.URL
	header http.Header
	body   []byte
}

// Do sends req through the Scope Gate. The request body is fully buffered.
// The returned response body is buffered too; it is safe to close it or not.
func (s *projectSender) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("transport: request and URL are required")
	}
	var body []byte
	if req.Body != nil && req.Body != http.NoBody {
		b, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("transport: read request body: %w", err)
		}
		body = b
	}
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	header := req.Header.Clone()
	if header == nil {
		header = make(http.Header)
	}
	header.Del("Host")
	u := *req.URL
	hr := hopRequest{method: method, url: &u, header: header, body: body}

	maxHops, follow := ctx.Value(followKey{}).(int)
	if follow && maxHops <= 0 {
		maxHops = s.gate.opts.MaxRedirects
	}

	for hop := 1; ; hop++ {
		resp, err := s.doWithRetry(ctx, hr, hop)
		if err != nil {
			return nil, err
		}
		if !follow || !isRedirect(resp.StatusCode) || resp.Header.Get("Location") == "" {
			return resp, nil
		}
		if hop > maxHops {
			return nil, fmt.Errorf("%w (limit %d)", ErrTooManyRedirects, maxHops)
		}
		next, err := hr.url.Parse(resp.Header.Get("Location"))
		if err != nil {
			return nil, errors.New("transport: invalid redirect location")
		}
		hr = nextHop(hr, resp.StatusCode, next)
	}
}

func isRedirect(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

// nextHop applies the method rewrite rules and strips credentials when the host changes.
func nextHop(prev hopRequest, status int, next *url.URL) hopRequest {
	method, body := prev.method, prev.body
	switch status {
	case http.StatusSeeOther:
		if method != http.MethodHead {
			method, body = http.MethodGet, nil
		}
	case http.StatusMovedPermanently, http.StatusFound:
		if method == http.MethodPost {
			method, body = http.MethodGet, nil
		}
	}
	header := prev.header.Clone()
	if body == nil {
		header.Del("Content-Type")
		header.Del("Content-Length")
		header.Del("Content-Encoding")
	}
	if !sameOrigin(prev.url, next) {
		for name := range header {
			if mask.IsSensitiveName(name) {
				delete(header, name)
			}
		}
	}
	return hopRequest{method: method, url: next, header: header, body: body}
}

func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Hostname(), b.Hostname()) && effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return defaultPortSSL
	}
	return defaultPort
}

func idempotent(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

// doWithRetry runs attempts of one hop. Only GET/HEAD/OPTIONS are retried, and
// only after a dial failure or a 429/503 response.
func (s *projectSender) doWithRetry(ctx context.Context, hr hopRequest, hop int) (*http.Response, error) {
	noRetry, _ := ctx.Value(noRetryKey{}).(bool)
	retriable := idempotent(hr.method) && !noRetry
	for attempt := 1; ; attempt++ {
		resp, err := s.attempt(ctx, hr, hop, attempt)
		canRetry := retriable && attempt <= s.gate.opts.MaxRetries && ctx.Err() == nil
		if err != nil {
			var de *dialError
			if canRetry && !errors.Is(err, ErrTimeout) && errors.As(err, &de) {
				if werr := sleepCtx(ctx, backoff(attempt)); werr != nil {
					return nil, cancelledError(ctx, hr.url)
				}
				continue
			}
			return nil, err
		}
		if canRetry && (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) {
			delay := backoff(attempt)
			if ra, ok := retryAfter(resp.Header.Get("Retry-After"), time.Now()); ok {
				delay = ra
			}
			if werr := sleepCtx(ctx, delay); werr != nil {
				return nil, cancelledError(ctx, hr.url)
			}
			continue
		}
		return resp, nil
	}
}

// backoff returns a full-jitter delay in [0, 200ms * 2^(attempt-1)].
func backoff(attempt int) time.Duration {
	ceiling := baseBackoff << min(attempt-1, 10)
	return time.Duration(rand.Int64N(int64(ceiling) + 1)) //nolint:gosec // jitter does not need a CSPRNG
}

// retryAfter parses Retry-After (seconds or HTTP date), capped at 5 seconds.
func retryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	var d time.Duration
	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			return 0, false
		}
		d = time.Duration(min(secs, int(maxRetryAfter/time.Second))) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = max(t.Sub(now), 0)
	} else {
		return 0, false
	}
	return min(d, maxRetryAfter), true
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func cancelledError(ctx context.Context, u *url.URL) error {
	return fmt.Errorf("transport: request to %q cancelled: %w", u.Hostname(), context.Cause(ctx))
}

// attempt runs one send attempt in the order: precheck, concurrency slot, rate
// limit, resolution and IP checks, scope_decision record, timed send with body
// capture, slot release, http_exchange record.
func (s *projectSender) attempt(ctx context.Context, hr hopRequest, hop, attempt int) (*http.Response, error) {
	d, target := checkURL(s.scope, hr.url)
	if !d.Allowed {
		return nil, s.deny(ctx, d, hr, hop, attempt, nil)
	}

	if err := s.limits.sem.Acquire(ctx, 1); err != nil {
		return nil, cancelledError(ctx, hr.url)
	}
	released := false
	release := func() {
		if !released {
			released = true
			s.limits.sem.Release(1)
		}
	}
	defer release()

	if err := s.limits.limiter.Wait(ctx); err != nil {
		if ctx.Err() != nil {
			return nil, cancelledError(ctx, hr.url)
		}
		return nil, fmt.Errorf("transport: rate limit wait for %q: %w", d.Host, err)
	}

	resolved := []netip.Addr{d.IP}
	if !d.IP.IsValid() {
		addrs, err := s.gate.resolver.LookupNetIP(ctx, "ip", d.Host)
		if err != nil || len(addrs) == 0 {
			if ctx.Err() != nil {
				return nil, cancelledError(ctx, hr.url)
			}
			if err == nil {
				err = errors.New("no addresses")
			}
			d.Reason = ReasonResolutionFailed
			rerr := &resolutionError{host: d.Host, err: err}
			if _, recErr := s.recordDecision(ctx, d, hr, hop, attempt, nil, nil); recErr != nil {
				return nil, errors.Join(rerr, recErr)
			}
			return nil, rerr
		}
		resolved = normalizeAddrs(addrs)
	}

	var matches []audit.IPMatch
	for _, ip := range resolved {
		v := classifyIP(ip, s.scope.internal)
		if !v.Allowed {
			d.Allowed = false
			d.Reason = ReasonInternalAddressBlocked
			return nil, s.deny(ctx, d, hr, hop, attempt, resolved)
		}
		if v.MatchedCIDR != "" {
			matches = append(matches, audit.IPMatch{IP: ip.String(), CIDR: v.MatchedCIDR})
		}
	}

	decisionID, err := s.recordDecision(ctx, d, hr, hop, attempt, resolved, matches)
	if err != nil {
		return nil, err
	}

	attemptCtx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	attemptCtx = withPinned(attemptCtx, &pinnedSet{addrs: resolved, internal: s.scope.internal, timeout: s.timeout})
	outReq, err := http.NewRequestWithContext(attemptCtx, hr.method, target.String(), bytes.NewReader(hr.body))
	if err != nil {
		return nil, errors.New("transport: build request")
	}
	if hr.body == nil {
		outReq.Body, outReq.GetBody, outReq.ContentLength = http.NoBody, nil, 0
	}
	outReq.Header = hr.header.Clone()

	start := time.Now()
	resp, sendErr := s.limits.client.Do(outReq)
	var (
		respBody  []byte
		truncated bool
	)
	if sendErr == nil {
		respBody, truncated, sendErr = readLimited(resp.Body, s.gate.opts.MaxBodyBytes)
		_ = resp.Body.Close()
	}
	elapsed := time.Since(start)
	release()

	errKind := ""
	if sendErr != nil {
		errKind = errorKind(ctx, attemptCtx, sendErr)
	}
	in := audit.ExchangeInput{
		ProjectID:       s.projectID,
		Actor:           audit.System(),
		ScopeDecisionID: decisionID,
		Hop:             hop,
		Attempt:         attempt,
		Duration:        elapsed,
		ErrorKind:       errKind,
		Request: audit.ExchangeRequest{
			Method: hr.method,
			URL:    target.String(),
			Header: outReq.Header,
			Body:   hr.body,
		},
	}
	if resp != nil {
		in.Response = &audit.ExchangeResponse{
			Status:        resp.StatusCode,
			Header:        resp.Header,
			Body:          respBody,
			BodyTruncated: truncated,
		}
	}
	recCtx, recCancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer recCancel()
	exchangeID, err := s.gate.recorder.RecordExchange(recCtx, s.gate.db, in)
	if err != nil {
		s.gate.logger.Warn("scope_gate_exchange_not_recorded", "host", d.Host)
		return nil, err
	}
	s.gate.logger.Debug("http_exchange", "host", d.Host, "reason", errKind, "event_id", exchangeID.String())

	if sendErr != nil {
		return nil, sendError(errKind, hr.method, d.Host, sendErr)
	}
	out := &http.Response{
		Status:        resp.Status,
		StatusCode:    resp.StatusCode,
		Proto:         resp.Proto,
		ProtoMajor:    resp.ProtoMajor,
		ProtoMinor:    resp.ProtoMinor,
		Header:        resp.Header,
		Trailer:       resp.Trailer,
		ContentLength: int64(len(respBody)),
		TLS:           resp.TLS,
		Request:       outReq.WithContext(ctx),
		Body: &capturedBody{
			Reader:     bytes.NewReader(respBody),
			exchangeID: exchangeID,
			truncated:  truncated,
			timing:     elapsed,
		},
	}
	return out, nil
}

// deny records a denied scope decision and returns the scope error (joined with
// the record error if recording failed).
func (s *projectSender) deny(ctx context.Context, d Decision, hr hopRequest, hop, attempt int, resolved []netip.Addr) error {
	se := &ScopeError{Reason: d.Reason, Host: d.Host}
	if _, err := s.recordDecision(ctx, d, hr, hop, attempt, resolved, nil); err != nil {
		return errors.Join(se, err)
	}
	return se
}

func (s *projectSender) recordDecision(ctx context.Context, d Decision, hr hopRequest, hop, attempt int, resolved []netip.Addr, matches []audit.IPMatch) (uuid.UUID, error) {
	allowed := d.Allowed && d.Reason == ""
	in := audit.ScopeDecisionInput{
		ProjectID:    s.projectID,
		Actor:        audit.System(),
		Allowed:      allowed,
		Reason:       d.Reason,
		Method:       hr.method,
		Host:         d.Host,
		Hop:          hop,
		Attempt:      attempt,
		URL:          hr.url.String(),
		ResolvedIPs:  addrStrings(resolved),
		MatchedEntry: d.MatchedEntry,
		MatchedCIDRs: matches,
	}
	if allowed {
		in.PinnedIPs = addrStrings(resolved)
	}
	recCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	id, err := s.gate.recorder.RecordScopeDecision(recCtx, s.gate.db, in)
	if err != nil {
		s.gate.logger.Warn("scope_gate_decision_not_recorded", "host", d.Host, "reason", d.Reason)
		return uuid.Nil, err
	}
	decision := "allowed"
	if !allowed {
		decision = "denied"
	}
	s.gate.logger.Info("scope_decision", "host", d.Host, "decision", decision, "reason", d.Reason, "event_id", id.String())
	return id, nil
}

func normalizeAddrs(addrs []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(addrs))
	seen := make(map[netip.Addr]struct{}, len(addrs))
	for _, a := range addrs {
		a = a.WithZone("").Unmap()
		if _, ok := seen[a]; ok {
			continue
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	return out
}

func addrStrings(addrs []netip.Addr) []string {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return out
}

func readLimited(r io.Reader, limit int64) ([]byte, bool, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(data)) > limit {
		return data[:limit], true, err
	}
	return data, false, err
}

func errorKind(parent, attemptCtx context.Context, err error) string {
	switch {
	case parent.Err() != nil:
		return audit.ErrorKindCancelled
	case errors.Is(attemptCtx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return audit.ErrorKindTimeout
	default:
		return audit.ErrorKindConnectionError
	}
}

// sendError builds the caller-facing error without the request URL (which may
// carry secrets), keeping the cause chain for errors.Is / errors.As.
func sendError(kind, method, host string, err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	switch kind {
	case audit.ErrorKindTimeout:
		return fmt.Errorf("%w: %s %q: %w", ErrTimeout, method, host, err)
	case audit.ErrorKindCancelled:
		return fmt.Errorf("transport: %s %q cancelled: %w", method, host, err)
	default:
		return fmt.Errorf("transport: %s %q failed: %w", method, host, err)
	}
}
