package authctx

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sudabon/whiteknight/internal/apierr"
)

const (
	// MaxRequestBytes is the maximum allowed JSON body size for POST /auth-contexts.
	MaxRequestBytes = 64 * 1024

	// MaxActiveContexts is the maximum number of active authentication contexts per project.
	MaxActiveContexts = 16

	minSecretLen = 8
	maxSecretLen = 4096

	minTokenNameLen = 1
	maxTokenNameLen = 64

	maxKnownObjectTypes = 32
	minKnownObjectIDs   = 1
	maxKnownObjectIDs   = 100
	minKnownObjectIDLen = 1
	maxKnownObjectIDLen = 128
)

var (
	namePattern       = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	objectTypePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	// RFC 9110 §5.6.2 tchar.
	httpTokenPattern = regexp.MustCompile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$")
)

var allowedRegisterKeys = map[string]struct{}{
	"name":             {},
	"kind":             {},
	"secret":           {},
	"header_name":      {},
	"cookie_name":      {},
	"known_object_ids": {},
}

var forbiddenAPIKeyHeaders = map[string]struct{}{
	"host":                {},
	"content-length":      {},
	"content-type":        {},
	"transfer-encoding":   {},
	"connection":          {},
	"keep-alive":          {},
	"proxy-connection":    {},
	"te":                  {},
	"trailer":             {},
	"upgrade":             {},
	"expect":              {},
	"cookie":              {},
	"proxy-authorization": {},
}

// RegisterInput holds a validated authentication context registration request.
type RegisterInput struct {
	Name           string
	Kind           Kind
	Secret         Secret
	HeaderName     string
	CookieName     string
	KnownObjectIDs map[string][]string
}

// ParseRegisterRequest parses and validates raw JSON bytes for POST /auth-contexts.
// All detected validation errors are collected and returned in an *apierr.Error.
// Error reasons for secret never include the input value or encoding/json error text.
func ParseRegisterRequest(raw []byte) (RegisterInput, error) {
	if len(raw) > MaxRequestBytes {
		return RegisterInput{}, apierr.InvalidRequest(
			"invalid auth context request",
			apierr.Detail{Field: "body", Reason: "must not exceed 65536 bytes"},
		)
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return RegisterInput{}, apierr.InvalidRequest(
			"invalid auth context request",
			apierr.Detail{Field: "body", Reason: "must be a valid JSON object"},
		)
	}

	var fields map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&fields); err != nil {
		return RegisterInput{}, apierr.InvalidRequest(
			"invalid auth context request",
			apierr.Detail{Field: "body", Reason: "must be a valid JSON object"},
		)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return RegisterInput{}, apierr.InvalidRequest(
			"invalid auth context request",
			apierr.Detail{Field: "body", Reason: "must contain a single JSON object"},
		)
	}
	if fields == nil {
		return RegisterInput{}, apierr.InvalidRequest(
			"invalid auth context request",
			apierr.Detail{Field: "body", Reason: "must be a valid JSON object"},
		)
	}

	var details []apierr.Detail

	// Detect unknown keys deterministically.
	var unknownKeys []string
	for k := range fields {
		if _, ok := allowedRegisterKeys[k]; !ok {
			unknownKeys = append(unknownKeys, k)
		}
	}
	slices.Sort(unknownKeys)
	for _, k := range unknownKeys {
		details = append(details, apierr.Detail{Field: k, Reason: "unknown field"})
	}

	var out RegisterInput

	// 1. kind
	kind, unsupportedKind, kindValid, kindDetails := parseKindField(fields)
	details = append(details, kindDetails...)
	out.Kind = kind

	// 2. name
	name, nameDetails := parseNameField(fields)
	details = append(details, nameDetails...)
	out.Name = name

	// 3. secret (always fixed error reasons; never echo input or json error)
	secret, secretDetails := parseSecretField(fields, kind, kindValid)
	details = append(details, secretDetails...)
	out.Secret = secret

	// 4. header_name (required for apikey, forbidden for all other kinds)
	headerName, headerDetails := parseHeaderNameField(fields, kind)
	details = append(details, headerDetails...)
	out.HeaderName = headerName

	// 5. cookie_name (required for cookie, forbidden for all other kinds)
	cookieName, cookieDetails := parseCookieNameField(fields, kind)
	details = append(details, cookieDetails...)
	out.CookieName = cookieName

	// 6. known_object_ids (optional)
	knownIDs, knownDetails := parseKnownObjectIDsField(fields)
	details = append(details, knownDetails...)
	out.KnownObjectIDs = knownIDs

	if unsupportedKind && len(details) == 1 {
		return RegisterInput{}, apierr.UnsupportedAuthKind(
			"login_flow authentication kind is not supported",
			details...,
		)
	}
	if len(details) > 0 {
		return RegisterInput{}, apierr.InvalidRequest("invalid auth context request", details...)
	}

	return out, nil
}

// ValidateRegisterInput validates a programmatically constructed RegisterInput.
func ValidateRegisterInput(in RegisterInput) (RegisterInput, error) {
	var details []apierr.Detail
	unsupportedKind := false
	kindValid := false

	switch in.Kind {
	case KindBearer, KindCookie, KindAPIKey:
		kindValid = true
	case KindLoginFlow:
		unsupportedKind = true
		details = append(details, apierr.Detail{Field: "kind", Reason: "login_flow is not supported"})
	case "":
		details = append(details, apierr.Detail{Field: "kind", Reason: "is required"})
	default:
		details = append(details, apierr.Detail{Field: "kind", Reason: "must be one of bearer, cookie, apikey"})
	}

	if in.Name == "" {
		details = append(details, apierr.Detail{Field: "name", Reason: "is required"})
	} else if err := ValidateName(in.Name); err != nil {
		details = append(details, apierr.Detail{Field: "name", Reason: err.Error()})
	}

	if in.Secret.Len() == 0 {
		details = append(details, apierr.Detail{Field: "secret", Reason: "is required"})
	} else if kindValid {
		if reason := validateSecretBytes(in.Kind, in.Secret.value); reason != "" {
			details = append(details, apierr.Detail{Field: "secret", Reason: reason})
		}
	}

	if in.Kind == KindAPIKey {
		if in.HeaderName == "" {
			details = append(details, apierr.Detail{Field: "header_name", Reason: "is required"})
		} else if err := ValidateHeaderName(in.HeaderName); err != nil {
			details = append(details, apierr.Detail{Field: "header_name", Reason: err.Error()})
		}
	} else if in.HeaderName != "" {
		details = append(details, apierr.Detail{Field: "header_name", Reason: "not allowed for this kind"})
	}

	if in.Kind == KindCookie {
		if in.CookieName == "" {
			details = append(details, apierr.Detail{Field: "cookie_name", Reason: "is required"})
		} else if err := ValidateCookieName(in.CookieName); err != nil {
			details = append(details, apierr.Detail{Field: "cookie_name", Reason: err.Error()})
		}
	} else if in.CookieName != "" {
		details = append(details, apierr.Detail{Field: "cookie_name", Reason: "not allowed for this kind"})
	}

	knownIDs, knownDetails := ValidateKnownObjectIDs(in.KnownObjectIDs)
	details = append(details, knownDetails...)

	if unsupportedKind && len(details) == 1 {
		return RegisterInput{}, apierr.UnsupportedAuthKind(
			"login_flow authentication kind is not supported",
			details...,
		)
	}
	if len(details) > 0 {
		return RegisterInput{}, apierr.InvalidRequest("invalid auth context request", details...)
	}

	out := in
	out.Secret = NewSecret(in.Secret.value)
	out.KnownObjectIDs = knownIDs
	return out, nil
}

func parseKindField(fields map[string]json.RawMessage) (kind Kind, unsupported, valid bool, details []apierr.Detail) {
	raw, ok := fields["kind"]
	if !ok {
		return "", false, false, []apierr.Detail{{Field: "kind", Reason: "is required"}}
	}
	var s string
	if err := decodeStrictString(raw, &s); err != nil {
		return "", false, false, []apierr.Detail{{Field: "kind", Reason: "must be a string"}}
	}
	k := Kind(s)
	switch k {
	case KindBearer, KindCookie, KindAPIKey:
		return k, false, true, nil
	case KindLoginFlow:
		return k, true, false, []apierr.Detail{{Field: "kind", Reason: "login_flow is not supported"}}
	default:
		return k, false, false, []apierr.Detail{{Field: "kind", Reason: "must be one of bearer, cookie, apikey"}}
	}
}

func parseNameField(fields map[string]json.RawMessage) (string, []apierr.Detail) {
	raw, ok := fields["name"]
	if !ok {
		return "", []apierr.Detail{{Field: "name", Reason: "is required"}}
	}
	var s string
	if err := decodeStrictString(raw, &s); err != nil {
		return "", []apierr.Detail{{Field: "name", Reason: "must be a string"}}
	}
	if err := ValidateName(s); err != nil {
		return "", []apierr.Detail{{Field: "name", Reason: err.Error()}}
	}
	return s, nil
}

func parseSecretField(fields map[string]json.RawMessage, kind Kind, kindValid bool) (Secret, []apierr.Detail) {
	raw, ok := fields["secret"]
	if !ok {
		return Secret{}, []apierr.Detail{{Field: "secret", Reason: "is required"}}
	}
	var s string
	if err := decodeStrictString(raw, &s); err != nil {
		// Fixed reason: never include input value or encoding/json error text.
		return Secret{}, []apierr.Detail{{Field: "secret", Reason: "must be a string"}}
	}
	b := []byte(s)
	if kindValid {
		if reason := validateSecretBytes(kind, b); reason != "" {
			return Secret{}, []apierr.Detail{{Field: "secret", Reason: reason}}
		}
	} else if kind != KindLoginFlow {
		if reason := validateGenericSecretBytes(b); reason != "" {
			return Secret{}, []apierr.Detail{{Field: "secret", Reason: reason}}
		}
	}
	return NewSecret(b), nil
}

func parseHeaderNameField(fields map[string]json.RawMessage, kind Kind) (string, []apierr.Detail) {
	raw, exists := fields["header_name"]
	if kind != KindAPIKey {
		if exists {
			return "", []apierr.Detail{{Field: "header_name", Reason: "not allowed for this kind"}}
		}
		return "", nil
	}
	if !exists {
		return "", []apierr.Detail{{Field: "header_name", Reason: "is required"}}
	}
	var s string
	if err := decodeStrictString(raw, &s); err != nil {
		return "", []apierr.Detail{{Field: "header_name", Reason: "must be a string"}}
	}
	if err := ValidateHeaderName(s); err != nil {
		return "", []apierr.Detail{{Field: "header_name", Reason: err.Error()}}
	}
	return s, nil
}

func parseCookieNameField(fields map[string]json.RawMessage, kind Kind) (string, []apierr.Detail) {
	raw, exists := fields["cookie_name"]
	if kind != KindCookie {
		if exists {
			return "", []apierr.Detail{{Field: "cookie_name", Reason: "not allowed for this kind"}}
		}
		return "", nil
	}
	if !exists {
		return "", []apierr.Detail{{Field: "cookie_name", Reason: "is required"}}
	}
	var s string
	if err := decodeStrictString(raw, &s); err != nil {
		return "", []apierr.Detail{{Field: "cookie_name", Reason: "must be a string"}}
	}
	if err := ValidateCookieName(s); err != nil {
		return "", []apierr.Detail{{Field: "cookie_name", Reason: err.Error()}}
	}
	return s, nil
}

func parseKnownObjectIDsField(fields map[string]json.RawMessage) (map[string][]string, []apierr.Detail) {
	raw, exists := fields["known_object_ids"]
	if !exists {
		return map[string][]string{}, nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, []apierr.Detail{{Field: "known_object_ids", Reason: "must be an object"}}
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawMap); err != nil || rawMap == nil {
		return nil, []apierr.Detail{{Field: "known_object_ids", Reason: "must be an object"}}
	}

	var details []apierr.Detail
	if len(rawMap) > maxKnownObjectTypes {
		details = append(details, apierr.Detail{
			Field:  "known_object_ids",
			Reason: fmt.Sprintf("must contain at most %d entries", maxKnownObjectTypes),
		})
	}

	keys := make([]string, 0, len(rawMap))
	for k := range rawMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	out := make(map[string][]string, len(rawMap))
	for _, k := range keys {
		fieldPrefix := "known_object_ids." + k
		if !objectTypePattern.MatchString(k) {
			details = append(details, apierr.Detail{
				Field:  fieldPrefix,
				Reason: "key must match ^[a-z][a-z0-9_]{0,63}$",
			})
		}

		valRaw := bytes.TrimSpace(rawMap[k])
		if len(valRaw) == 0 || valRaw[0] != '[' {
			details = append(details, apierr.Detail{
				Field:  fieldPrefix,
				Reason: "must be an array of strings",
			})
			continue
		}
		var rawItems []json.RawMessage
		if err := json.Unmarshal(valRaw, &rawItems); err != nil {
			details = append(details, apierr.Detail{
				Field:  fieldPrefix,
				Reason: "must be an array of strings",
			})
			continue
		}

		if len(rawItems) < minKnownObjectIDs || len(rawItems) > maxKnownObjectIDs {
			details = append(details, apierr.Detail{
				Field:  fieldPrefix,
				Reason: fmt.Sprintf("must contain between %d and %d entries", minKnownObjectIDs, maxKnownObjectIDs),
			})
		}

		seen := make(map[string]struct{}, len(rawItems))
		ids := make([]string, 0, len(rawItems))
		for i, itemRaw := range rawItems {
			itemField := fmt.Sprintf("%s[%d]", fieldPrefix, i)
			var s string
			if err := decodeStrictString(itemRaw, &s); err != nil {
				details = append(details, apierr.Detail{Field: itemField, Reason: "must be a string"})
				continue
			}
			if err := validateObjectID(s); err != nil {
				details = append(details, apierr.Detail{Field: itemField, Reason: err.Error()})
				continue
			}
			if _, dup := seen[s]; dup {
				details = append(details, apierr.Detail{Field: itemField, Reason: "duplicate object id"})
				continue
			}
			seen[s] = struct{}{}
			ids = append(ids, s)
		}
		out[k] = ids
	}

	if len(details) > 0 {
		return nil, details
	}
	return out, nil
}

// ValidateName validates an authentication context name.
func ValidateName(name string) error {
	if !namePattern.MatchString(name) {
		return errors.New("must start with an ASCII letter and contain 1 to 64 ASCII letters, digits, '_' or '-'")
	}
	if strings.EqualFold(name, AnonymousName) {
		return errors.New("reserved name")
	}
	return nil
}

// ValidateSecret validates a credential secret for the given kind.
// Returned errors use fixed reason codes and never include the secret value.
func ValidateSecret(kind Kind, secret string) error {
	if reason := validateSecretBytes(kind, []byte(secret)); reason != "" {
		return errors.New(reason)
	}
	return nil
}

func validateSecretBytes(kind Kind, b []byte) string {
	if len(b) < minSecretLen || len(b) > maxSecretLen {
		return "length_out_of_range"
	}
	switch kind {
	case KindBearer:
		for _, c := range b {
			if c < 0x21 || c > 0x7E {
				return "invalid_character"
			}
		}
	case KindCookie:
		for _, c := range b {
			if c < 0x21 || c > 0x7E || c == '"' || c == ',' || c == ';' || c == '\\' {
				return "invalid_character"
			}
		}
	case KindAPIKey:
		for _, c := range b {
			if c < 0x20 || c > 0x7E {
				return "invalid_character"
			}
		}
		if b[0] == ' ' || b[len(b)-1] == ' ' {
			return "leading_or_trailing_whitespace"
		}
	default:
		return validateGenericSecretBytes(b)
	}
	return ""
}

func validateGenericSecretBytes(b []byte) string {
	if len(b) < minSecretLen || len(b) > maxSecretLen {
		return "length_out_of_range"
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7E {
			return "invalid_character"
		}
	}
	return ""
}

// ValidateHeaderName validates an apikey header_name against RFC 9110 tchar,
// length 1..64, and the forbidden header list.
func ValidateHeaderName(name string) error {
	if len(name) < minTokenNameLen || len(name) > maxTokenNameLen {
		return fmt.Errorf("must be between %d and %d characters", minTokenNameLen, maxTokenNameLen)
	}
	if !httpTokenPattern.MatchString(name) {
		return errors.New("must contain only HTTP token characters")
	}
	if _, forbidden := forbiddenAPIKeyHeaders[strings.ToLower(name)]; forbidden {
		return errors.New("header name is forbidden")
	}
	return nil
}

// ValidateCookieName validates a cookie_name against RFC 9110 tchar and length 1..64.
func ValidateCookieName(name string) error {
	if len(name) < minTokenNameLen || len(name) > maxTokenNameLen {
		return fmt.Errorf("must be between %d and %d characters", minTokenNameLen, maxTokenNameLen)
	}
	if !httpTokenPattern.MatchString(name) {
		return errors.New("must contain only HTTP token characters")
	}
	return nil
}

// ValidateKnownObjectIDs validates an in-memory known_object_ids map and returns
// a normalized non-nil copy preserving element order.
func ValidateKnownObjectIDs(in map[string][]string) (map[string][]string, []apierr.Detail) {
	if len(in) == 0 {
		return map[string][]string{}, nil
	}

	var details []apierr.Detail
	if len(in) > maxKnownObjectTypes {
		details = append(details, apierr.Detail{
			Field:  "known_object_ids",
			Reason: fmt.Sprintf("must contain at most %d entries", maxKnownObjectTypes),
		})
	}

	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	out := make(map[string][]string, len(in))
	for _, k := range keys {
		fieldPrefix := "known_object_ids." + k
		if !objectTypePattern.MatchString(k) {
			details = append(details, apierr.Detail{
				Field:  fieldPrefix,
				Reason: "key must match ^[a-z][a-z0-9_]{0,63}$",
			})
		}

		items := in[k]
		if len(items) < minKnownObjectIDs || len(items) > maxKnownObjectIDs {
			details = append(details, apierr.Detail{
				Field:  fieldPrefix,
				Reason: fmt.Sprintf("must contain between %d and %d entries", minKnownObjectIDs, maxKnownObjectIDs),
			})
		}

		seen := make(map[string]struct{}, len(items))
		ids := make([]string, 0, len(items))
		for i, s := range items {
			itemField := fmt.Sprintf("%s[%d]", fieldPrefix, i)
			if err := validateObjectID(s); err != nil {
				details = append(details, apierr.Detail{Field: itemField, Reason: err.Error()})
				continue
			}
			if _, dup := seen[s]; dup {
				details = append(details, apierr.Detail{Field: itemField, Reason: "duplicate object id"})
				continue
			}
			seen[s] = struct{}{}
			ids = append(ids, s)
		}
		out[k] = ids
	}

	if len(details) > 0 {
		return nil, details
	}
	return out, nil
}

func validateObjectID(s string) error {
	if !utf8.ValidString(s) {
		return errors.New("must be valid UTF-8")
	}
	n := utf8.RuneCountInString(s)
	if n < minKnownObjectIDLen || n > maxKnownObjectIDLen {
		return fmt.Errorf("must be between %d and %d characters", minKnownObjectIDLen, maxKnownObjectIDLen)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return errors.New("must not contain control characters")
		}
	}
	return nil
}

func decodeStrictString(raw json.RawMessage, dst *string) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return errors.New("not a string")
	}
	return json.Unmarshal(trimmed, dst)
}
