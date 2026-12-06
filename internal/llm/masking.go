package llm

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/sudabon/whiteknight/internal/mask"
)

// Masker is the audit masker contract the gateway depends on.
type Masker interface {
	// MaskSecrets replaces every registered secret of the project in texts
	// with "****". It fails when the secrets cannot be obtained.
	MaskSecrets(ctx context.Context, projectID uuid.UUID, texts []string) ([]string, error)
	// IsSensitiveName reports whether the audit trail masks the values of the
	// header with this name.
	IsSensitiveName(name string) bool
}

// NewAuditMasker adapts the audit masker (registered project secrets and
// sensitive header names) to Masker.
func NewAuditMasker(m *mask.Masker) Masker {
	return auditMasker{m: m}
}

type auditMasker struct {
	m *mask.Masker
}

func (a auditMasker) MaskSecrets(ctx context.Context, projectID uuid.UUID, texts []string) ([]string, error) {
	pm, err := a.m.ForProject(ctx, projectID)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(texts))
	for i, s := range texts {
		out[i] = pm.String(s)
	}
	return out, nil
}

func (auditMasker) IsSensitiveName(name string) bool {
	return mask.IsSensitiveName(name)
}

var errMaskerResult = errors.New("masker returned a wrong number of texts")

var (
	gatewaySensitiveExact = []string{"authorization", "proxy-authorization", "cookie", "set-cookie"}
	gatewaySensitiveParts = []string{"api-key", "apikey", "api_key", "token", "secret"}

	// A header line: optional indent, a field name, a colon, and the value up to the end of the line.
	headerLinePattern = regexp.MustCompile("(?m)^([ \\t]*)([!#$%&'*+.^_`|~0-9A-Za-z-]+)[ \\t]*:[ \\t]*[^\\r\\n]*")
	// A JSON member whose value is a string: "name": "value".
	jsonMemberPattern = regexp.MustCompile(`"((?:[^"\\\r\n]|\\.)*)"\s*:\s*"(?:[^"\\]|\\.)*"`)
	// A bearer credential (RFC 6750 b64token).
	bearerPattern = regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9\-._~+/]+=*`)
)

func gatewaySensitiveName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if slices.Contains(gatewaySensitiveExact, lower) {
		return true
	}
	for _, part := range gatewaySensitiveParts {
		if strings.Contains(lower, part) {
			return true
		}
	}
	return false
}

// maskMessages returns masked copies of msgs: registered secrets first (so
// patterns cannot alter them before the exact match), then header lines,
// JSON members, and bearer credentials. Header names are the union of the
// gateway's list and the audit masker's, so the gateway never masks less
// than the audit trail. Any masker failure is returned and nothing is sent.
func maskMessages(ctx context.Context, masker Masker, projectID uuid.UUID, msgs []Message) ([]Message, error) {
	texts := make([]string, len(msgs))
	for i, m := range msgs {
		// Measure and mask exactly what will be sent: JSON encoding replaces invalid UTF-8.
		texts[i] = strings.ToValidUTF8(m.Content, "�")
	}
	masked, err := masker.MaskSecrets(ctx, projectID, texts)
	if err != nil {
		return nil, err
	}
	if len(masked) != len(texts) {
		return nil, errMaskerResult
	}
	sensitive := func(name string) bool {
		return gatewaySensitiveName(name) || masker.IsSensitiveName(name)
	}
	out := make([]Message, len(msgs))
	for i, m := range msgs {
		out[i] = Message{Role: m.Role, Content: maskPatterns(masked[i], sensitive)}
	}
	return out, nil
}

func maskPatterns(s string, sensitive func(string) bool) string {
	s = headerLinePattern.ReplaceAllStringFunc(s, func(line string) string {
		m := headerLinePattern.FindStringSubmatch(line)
		if !sensitive(m[2]) {
			return line
		}
		return m[1] + m[2] + ": " + mask.Replacement
	})
	s = jsonMemberPattern.ReplaceAllStringFunc(s, func(member string) string {
		m := jsonMemberPattern.FindStringSubmatch(member)
		name := m[1]
		var decoded string
		if err := json.Unmarshal([]byte(`"`+name+`"`), &decoded); err == nil {
			name = decoded
		}
		if !sensitive(name) {
			return member
		}
		return `"` + m[1] + `": "` + mask.Replacement + `"`
	})
	return bearerPattern.ReplaceAllString(s, "${1} "+mask.Replacement)
}

// promptBytes is the UTF-8 size of all message contents.
func promptBytes(msgs []Message) int {
	n := 0
	for _, m := range msgs {
		n += len(m.Content)
	}
	return n
}
