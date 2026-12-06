// Package mask replaces secrets with a fixed placeholder before data is persisted,
// displayed, or sent to other services. Every capability that handles request,
// response, or tool data uses the same rules from this package.
package mask

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/google/uuid"
)

// Replacement is the fixed placeholder substituted for every secret. It never
// depends on the length of the original value.
const Replacement = "****"

// ErrSecretSource indicates that registered secrets could not be obtained, so
// masking cannot be guaranteed. Callers must fail closed.
var ErrSecretSource = errors.New("mask: secret source failed")

var (
	sensitiveExactNames = []string{"authorization", "proxy-authorization", "cookie", "set-cookie"}
	sensitiveNameParts  = []string{"api-key", "api_key", "apikey", "token", "secret"}
)

// IsSensitiveName reports whether a header or query parameter name always carries a
// secret value (Authorization, Proxy-Authorization, Cookie, Set-Cookie, or names
// containing api-key, api_key, apikey, token, or secret, case-insensitively).
func IsSensitiveName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if slices.Contains(sensitiveExactNames, lower) {
		return true
	}
	for _, part := range sensitiveNameParts {
		if strings.Contains(lower, part) {
			return true
		}
	}
	return false
}

// SecretSource supplies the secrets registered for a project (for example the
// credentials of its authentication contexts).
type SecretSource interface {
	Secrets(ctx context.Context, projectID uuid.UUID) ([]string, error)
}

// NoSecrets is a SecretSource with no registered secrets.
type NoSecrets struct{}

// Secrets returns no secrets.
func (NoSecrets) Secrets(context.Context, uuid.UUID) ([]string, error) {
	return nil, nil
}

// Masker builds project-bound maskers from a SecretSource.
type Masker struct {
	source SecretSource
}

// New returns a Masker that reads registered secrets from source. A nil source
// is treated as NoSecrets.
func New(source SecretSource) *Masker {
	if source == nil {
		source = NoSecrets{}
	}
	return &Masker{source: source}
}

// ForProject returns a ProjectMasker holding the project's current secrets. It
// returns an error wrapping ErrSecretSource when the secrets cannot be obtained.
func (m *Masker) ForProject(ctx context.Context, projectID uuid.UUID) (*ProjectMasker, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil masker", ErrSecretSource)
	}
	secrets, err := m.source.Secrets(ctx, projectID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSecretSource, err)
	}
	return WithSecrets(secrets), nil
}

// ProjectMasker applies the name rules and a fixed set of registered secrets.
// It is safe for concurrent use.
type ProjectMasker struct {
	// needles are every encoded form of every secret, longest first.
	needles []string
}

// WithSecrets returns a ProjectMasker for the given secrets. With no secrets
// only the header and query name rules apply.
func WithSecrets(secrets []string) *ProjectMasker {
	seen := make(map[string]struct{})
	var needles []string
	for _, s := range secrets {
		if s == "" {
			continue
		}
		for _, form := range encodedForms(s) {
			if form == "" {
				continue
			}
			if _, ok := seen[form]; ok {
				continue
			}
			seen[form] = struct{}{}
			needles = append(needles, form)
		}
	}
	slices.SortStableFunc(needles, func(a, b string) int {
		return cmp.Compare(len(b), len(a))
	})
	return &ProjectMasker{needles: needles}
}

// encodedForms returns the raw value, its URL-encoded forms, and its JSON-escaped forms.
func encodedForms(s string) []string {
	forms := []string{s, url.QueryEscape(s), url.PathEscape(s)}
	if b, err := json.Marshal(s); err == nil {
		forms = append(forms, string(b[1:len(b)-1]))
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err == nil {
		b := bytes.TrimSpace(buf.Bytes())
		forms = append(forms, string(b[1:len(b)-1]))
	}
	return forms
}

// String replaces every occurrence of a registered secret in s.
func (p *ProjectMasker) String(s string) string {
	if p == nil {
		return s
	}
	for _, n := range p.needles {
		if strings.Contains(s, n) {
			s = strings.ReplaceAll(s, n, Replacement)
		}
	}
	return s
}

// Bytes returns a copy of b with every occurrence of a registered secret replaced.
func (p *ProjectMasker) Bytes(b []byte) []byte {
	out := bytes.Clone(b)
	if p == nil {
		return out
	}
	for _, n := range p.needles {
		nb := []byte(n)
		if bytes.Contains(out, nb) {
			out = bytes.ReplaceAll(out, nb, []byte(Replacement))
		}
	}
	return out
}

// Header returns a masked copy of h. Values of sensitive header names become
// Replacement; other values have registered secrets replaced.
func (p *ProjectMasker) Header(h http.Header) http.Header {
	if h == nil {
		return nil
	}
	out := make(http.Header, len(h))
	for name, values := range h {
		masked := make([]string, len(values))
		for i, v := range values {
			if IsSensitiveName(name) {
				masked[i] = Replacement
			} else {
				masked[i] = p.String(v)
			}
		}
		out[name] = masked
	}
	return out
}

// URL masks a URL string: values of query parameters with sensitive names and
// userinfo passwords become Replacement, and registered secrets are replaced
// anywhere in the URL. Unparseable input is masked as a plain string.
func (p *ProjectMasker) URL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return p.String(raw)
	}
	maskedPassword := false
	if u.User != nil {
		if _, hasPassword := u.User.Password(); hasPassword {
			// url.URL escapes '*' in userinfo, so substitute after serialization.
			u.User = url.UserPassword(u.User.Username(), passwordPlaceholder)
			maskedPassword = true
		}
	}
	u.RawQuery = maskQuery(u.RawQuery)
	out := u.String()
	if maskedPassword {
		out = strings.Replace(out, ":"+passwordPlaceholder+"@", ":"+Replacement+"@", 1)
	}
	return p.String(out)
}

const passwordPlaceholder = "WKMASKEDPASSWORD"

// maskQuery replaces the values of sensitive query parameters while keeping the
// original order and encoding of every other parameter.
func maskQuery(rawQuery string) string {
	if rawQuery == "" {
		return rawQuery
	}
	parts := strings.Split(rawQuery, "&")
	for i, part := range parts {
		key, _, hasValue := strings.Cut(part, "=")
		name, err := url.QueryUnescape(key)
		if err != nil {
			name = key
		}
		if hasValue && IsSensitiveName(name) {
			parts[i] = key + "=" + Replacement
		}
	}
	return strings.Join(parts, "&")
}
