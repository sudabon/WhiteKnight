package checks

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
)

type authContextKey struct{}

// NewRequest builds an *http.Request from a PlannedRequest, attaching the
// planned AuthCtx to the request context and configuring a replayable GetBody.
func NewRequest(ctx context.Context, pr PlannedRequest) (*http.Request, error) {
	if ctx == nil {
		return nil, errors.New("context must not be nil")
	}
	if pr.AuthCtx == "" {
		return nil, errors.New("auth context is required")
	}
	method, err := canonicalMethod(pr.Method)
	if err != nil {
		return nil, err
	}
	if _, urlErr := canonicalURL(pr.URL); urlErr != nil {
		return nil, urlErr
	}
	headers, err := canonicalHeaders(pr.Headers)
	if err != nil {
		return nil, err
	}

	body := slices.Clone(pr.Body)
	reqCtx := context.WithValue(ctx, authContextKey{}, pr.AuthCtx)
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, pr.URL, bodyReader)
	if err != nil {
		return nil, err
	}
	if len(body) == 0 {
		req.Body = http.NoBody
		req.ContentLength = 0
		req.GetBody = func() (io.ReadCloser, error) { return http.NoBody, nil }
	} else {
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(body)), nil
		}
	}
	for _, h := range headers {
		req.Header.Set(h.Name, h.Value)
	}
	return req, nil
}

// AuthContextOf returns the authentication context name attached to req by NewRequest.
func AuthContextOf(req *http.Request) (string, bool) {
	if req == nil {
		return "", false
	}
	name, ok := req.Context().Value(authContextKey{}).(string)
	if !ok || name == "" {
		return "", false
	}
	return name, true
}
