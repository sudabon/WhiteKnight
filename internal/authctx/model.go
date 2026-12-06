// Package authctx manages project-scoped authentication contexts, encrypted
// credential storage, secret provisioning for masking, planning metadata, and
// the request-time credential injection harness.
package authctx

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/mask"
	"github.com/sudabon/whiteknight/internal/project"
)

// Kind identifies the authentication mechanism of an authentication context.
type Kind string

const (
	KindBearer Kind = "bearer"
	KindCookie Kind = "cookie"
	KindAPIKey Kind = "apikey"

	// KindLoginFlow is recognized only to reject it with unsupported_auth_kind in MVP.
	KindLoginFlow Kind = "login_flow"
)

const (
	// AnonymousName is the reserved name of the implicit unauthenticated context.
	AnonymousName = "anonymous"

	// MaskedSecret is the fixed placeholder emitted anywhere a Secret is formatted or serialized.
	MaskedSecret = mask.Replacement
)

// HeaderPreview describes one credential header with a non-secret display placeholder.
type HeaderPreview struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Context holds the non-secret fields of a registered authentication context.
type Context struct {
	ID             uuid.UUID
	ProjectID      uuid.UUID
	Name           string
	Kind           Kind
	HeaderName     string
	CookieName     string
	KnownObjectIDs map[string][]string
	CreatedBy      string
	CreatedAt      project.Timestamp
	DeletedBy      *string
	DeletedAt      *time.Time
}

// Secret wraps raw credential bytes so that formatting, JSON serialization,
// and structured logging always emit "****" instead of plaintext.
type Secret struct {
	value []byte
}

// NewSecret constructs a Secret holding a private copy of raw.
func NewSecret(raw []byte) Secret {
	return Secret{value: bytes.Clone(raw)}
}

// NewSecretString constructs a Secret holding a private copy of s.
func NewSecretString(s string) Secret {
	return Secret{value: []byte(s)}
}

// Bytes returns a copy of the underlying raw credential bytes.
func (s Secret) Bytes() []byte {
	return bytes.Clone(s.value)
}

// Len returns the byte length of the secret.
func (s Secret) Len() int {
	return len(s.value)
}

// String implements fmt.Stringer and always returns "****".
func (s Secret) String() string {
	return MaskedSecret
}

// GoString implements fmt.GoStringer and always returns "****".
func (s Secret) GoString() string {
	return MaskedSecret
}

// Format implements fmt.Formatter and always writes "****".
func (s Secret) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(MaskedSecret))
}

// MarshalJSON implements json.Marshaler and always serializes as "****".
func (s Secret) MarshalJSON() ([]byte, error) {
	return json.Marshal(MaskedSecret)
}

// LogValue implements slog.LogValuer and always returns "****".
func (s Secret) LogValue() slog.Value {
	return slog.StringValue(MaskedSecret)
}

// CredentialHeaders returns the HTTP header names attached when sending a request
// for the given kind and headerName.
func CredentialHeaders(kind Kind, headerName string) []string {
	switch kind {
	case KindBearer:
		return []string{"Authorization"}
	case KindCookie:
		return []string{"Cookie"}
	case KindAPIKey:
		return []string{headerName}
	default:
		return []string{}
	}
}

// Preview returns the display-only credential header preview with the
// {{auth:<name>}} placeholder in the credential value position.
func Preview(kind Kind, name, headerName, cookieName string) []HeaderPreview {
	placeholder := "{{auth:" + name + "}}"
	switch kind {
	case KindBearer:
		return []HeaderPreview{{
			Name:  "Authorization",
			Value: "Bearer " + placeholder,
		}}
	case KindCookie:
		return []HeaderPreview{{
			Name:  "Cookie",
			Value: cookieName + "=" + placeholder,
		}}
	case KindAPIKey:
		return []HeaderPreview{{
			Name:  headerName,
			Value: placeholder,
		}}
	default:
		return []HeaderPreview{}
	}
}

func cloneKnownObjectIDs(src map[string][]string) map[string][]string {
	if len(src) == 0 {
		return map[string][]string{}
	}
	out := make(map[string][]string, len(src))
	for k, v := range src {
		out[k] = slices.Clone(v)
	}
	return out
}

func cloneContext(c Context) Context {
	c.KnownObjectIDs = cloneKnownObjectIDs(c.KnownObjectIDs)
	if c.DeletedBy != nil {
		v := *c.DeletedBy
		c.DeletedBy = &v
	}
	if c.DeletedAt != nil {
		v := *c.DeletedAt
		c.DeletedAt = &v
	}
	return c
}
