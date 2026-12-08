package authctx

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/textproto"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/checks"
)

var (
	// ErrNoAuthContext indicates the request carried no authentication context name.
	ErrNoAuthContext = errors.New("authctx: request has no auth context")

	// ErrUnknownAuthContext indicates the request named an unregistered or deleted auth context.
	ErrUnknownAuthContext = errors.New("authctx: unknown auth context")

	// ErrCredentialHeaderPresent indicates the incoming request already carried
	// a credential header before the harness could attach credentials.
	ErrCredentialHeaderPresent = errors.New("authctx: request already contains a credential header")
)

type credentialHeader struct {
	name  string
	value Secret
}

// Harness is a checks.Sender decorator that injects authentication headers
// immediately before handing requests to the Scope Gate. It never mutates the
// caller's *http.Request and never performs string placeholder substitution.
type Harness struct {
	next      checks.Sender
	headers   map[string]credentialHeader
	forbidden map[string]struct{}
}

// Ensure *Harness implements checks.Sender.
var _ checks.Sender = (*Harness)(nil)

// NewHarness loads and decrypts all active authentication contexts for projectID
// into an in-memory snapshot and returns a Harness decorating next. If any active
// credential fails decryption, NewHarness fails closed and returns an error.
func (s *Service) NewHarness(ctx context.Context, projectID uuid.UUID, next checks.Sender) (*Harness, error) {
	if next == nil {
		return nil, errors.New("authctx: next sender must not be nil")
	}
	items, err := s.repo.ListActiveWithSecrets(ctx, s.pool, projectID)
	if err != nil {
		return nil, err
	}

	headers := make(map[string]credentialHeader, len(items))
	forbidden := map[string]struct{}{
		"Authorization":       {},
		"Proxy-Authorization": {},
		"Cookie":              {},
	}

	for _, item := range items {
		hdr, err := buildCredentialHeader(item.Context, item.Secret)
		if err != nil {
			return nil, err
		}
		headers[item.Context.Name] = hdr
		forbidden[textproto.CanonicalMIMEHeaderKey(hdr.name)] = struct{}{}
	}

	return &Harness{
		next:      next,
		headers:   headers,
		forbidden: forbidden,
	}, nil
}

func buildCredentialHeader(c Context, secret Secret) (credentialHeader, error) {
	raw := secret.Bytes()
	defer clear(raw)

	switch c.Kind {
	case KindBearer:
		val := make([]byte, len("Bearer ")+len(raw))
		copy(val, "Bearer ")
		copy(val[len("Bearer "):], raw)
		sec := NewSecret(val)
		clear(val)
		return credentialHeader{name: "Authorization", value: sec}, nil
	case KindCookie:
		prefix := c.CookieName + "="
		val := make([]byte, len(prefix)+len(raw))
		copy(val, prefix)
		copy(val[len(prefix):], raw)
		sec := NewSecret(val)
		clear(val)
		return credentialHeader{name: "Cookie", value: sec}, nil
	case KindAPIKey:
		return credentialHeader{name: c.HeaderName, value: NewSecret(raw)}, nil
	default:
		return credentialHeader{}, fmt.Errorf("authctx: unsupported kind %q for %q", c.Kind, c.Name)
	}
}

// Do attaches the credential header for checks.AuthContextOf(req) onto a cloned
// request and forwards it to next. Requests missing an auth context name, naming
// an unknown/deleted context, or already carrying any forbidden credential header
// are rejected fail-closed without calling next.
func (h *Harness) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	if h == nil || h.next == nil {
		return nil, errors.New("authctx: harness is not initialized")
	}
	if req == nil {
		return nil, ErrNoAuthContext
	}

	name, ok := checks.AuthContextOf(req)
	if !ok {
		return nil, ErrNoAuthContext
	}

	for k := range req.Header {
		canon := textproto.CanonicalMIMEHeaderKey(k)
		if _, banned := h.forbidden[canon]; banned {
			return nil, fmt.Errorf("%w: %s", ErrCredentialHeaderPresent, canon)
		}
	}

	callCtx := ctx
	if callCtx == nil {
		callCtx = req.Context()
	}

	if name == AnonymousName {
		return h.next.Do(callCtx, req.Clone(callCtx))
	}

	cred, exists := h.headers[name]
	if !exists {
		return nil, fmt.Errorf("%w: %q", ErrUnknownAuthContext, name)
	}

	out := req.Clone(callCtx)
	if out.Header == nil {
		out.Header = make(http.Header)
	}
	valBytes := cred.value.Bytes()
	out.Header.Set(cred.name, string(valBytes))
	clear(valBytes)

	return h.next.Do(callCtx, out)
}
