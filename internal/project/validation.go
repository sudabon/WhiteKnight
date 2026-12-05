package project

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sudabon/whiteknight/internal/apierr"
)

const (
	MaxMetadataBytes = 64 * 1024

	minNameLen = 1
	maxNameLen = 100

	maxStartURLLen = 2048

	minAllowedDomains = 1
	maxAllowedDomains = 100

	maxInternalCIDRs = 32

	defaultRateLimitRPS          = 5.0
	minRateLimitRPS              = 0.1
	maxRateLimitRPS              = 50.0
	defaultMaxConcurrency        = 2
	minMaxConcurrency            = 1
	maxMaxConcurrency            = 16
	defaultRequestTimeoutSeconds = 30
	minRequestTimeoutSeconds     = 1
	maxRequestTimeoutSeconds     = 300
)

var allowedMetadataKeys = map[string]struct{}{
	"name":                    {},
	"start_url":               {},
	"allowed_api_domains":     {},
	"allowed_internal_cidrs":  {},
	"rate_limit_rps":          {},
	"max_concurrency":         {},
	"request_timeout_seconds": {},
}

// Metadata holds validated and normalized project settings parsed from POST /projects.
type Metadata struct {
	Name                  string
	StartURL              string
	AllowedAPIDomains     []string
	AllowedHostPatterns   []HostPattern
	AllowedInternalCIDRs  []string
	AllowedInternalPrefix []netip.Prefix
	RateLimitRPS          float64
	MaxConcurrency        int
	RequestTimeoutSeconds int
}

// ParseMetadata validates and normalizes raw JSON bytes for the metadata part.
// All validation errors are collected and returned together in an *apierr.Error (422).
func ParseMetadata(raw []byte) (Metadata, error) {
	if len(raw) > MaxMetadataBytes {
		return Metadata{}, apierr.InvalidRequest(
			"invalid project metadata",
			apierr.Detail{Field: "metadata", Reason: "must not exceed 65536 bytes"},
		)
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return Metadata{}, apierr.InvalidRequest(
			"invalid project metadata",
			apierr.Detail{Field: "metadata", Reason: "must be a valid JSON object"},
		)
	}

	var fields map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&fields); err != nil {
		return Metadata{}, apierr.InvalidRequest(
			"invalid project metadata",
			apierr.Detail{Field: "metadata", Reason: "must be valid JSON"},
		)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Metadata{}, apierr.InvalidRequest(
			"invalid project metadata",
			apierr.Detail{Field: "metadata", Reason: "must contain a single JSON object"},
		)
	}
	if fields == nil {
		return Metadata{}, apierr.InvalidRequest(
			"invalid project metadata",
			apierr.Detail{Field: "metadata", Reason: "must be a JSON object"},
		)
	}

	var details []apierr.Detail

	// Detect unknown keys deterministically.
	var unknownKeys []string
	for k := range fields {
		if _, ok := allowedMetadataKeys[k]; !ok {
			unknownKeys = append(unknownKeys, k)
		}
	}
	slices.Sort(unknownKeys)
	for _, k := range unknownKeys {
		details = append(details, apierr.Detail{Field: k, Reason: "unknown field"})
	}

	var out Metadata

	name, nameDetails := validateNameField(fields)
	details = append(details, nameDetails...)
	out.Name = name

	startURL, urlDetails := validateStartURLField(fields)
	details = append(details, urlDetails...)
	out.StartURL = startURL

	domains, patterns, domainDetails := validateAllowedDomainsField(fields)
	details = append(details, domainDetails...)
	out.AllowedAPIDomains = domains
	out.AllowedHostPatterns = patterns

	cidrs, prefixes, cidrDetails := validateInternalCIDRsField(fields)
	details = append(details, cidrDetails...)
	out.AllowedInternalCIDRs = cidrs
	out.AllowedInternalPrefix = prefixes

	rps, rpsDetails := validateRateLimitField(fields)
	details = append(details, rpsDetails...)
	out.RateLimitRPS = rps

	conc, concDetails := validateIntField(fields, "max_concurrency", defaultMaxConcurrency, minMaxConcurrency, maxMaxConcurrency)
	details = append(details, concDetails...)
	out.MaxConcurrency = conc

	timeout, timeoutDetails := validateIntField(fields, "request_timeout_seconds", defaultRequestTimeoutSeconds, minRequestTimeoutSeconds, maxRequestTimeoutSeconds)
	details = append(details, timeoutDetails...)
	out.RequestTimeoutSeconds = timeout

	if len(details) > 0 {
		return Metadata{}, apierr.InvalidRequest("invalid project metadata", details...)
	}

	return out, nil
}

func validateNameField(fields map[string]json.RawMessage) (string, []apierr.Detail) {
	raw, ok := fields["name"]
	if !ok {
		return "", []apierr.Detail{{Field: "name", Reason: "is required"}}
	}
	var s string
	if err := decodeStrictString(raw, &s); err != nil {
		return "", []apierr.Detail{{Field: "name", Reason: "must be a string"}}
	}
	name, err := ValidateName(s)
	if err != nil {
		return "", []apierr.Detail{{Field: "name", Reason: err.Error()}}
	}
	return name, nil
}

// ValidateName trims leading/trailing whitespace and validates length (1..100) and no control characters.
func ValidateName(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", errors.New("must be valid UTF-8")
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", errors.New("must not contain control characters")
		}
	}
	trimmed := strings.TrimSpace(raw)
	n := utf8.RuneCountInString(trimmed)
	if n < minNameLen || n > maxNameLen {
		return "", fmt.Errorf("must be between %d and %d characters", minNameLen, maxNameLen)
	}
	return trimmed, nil
}

func validateStartURLField(fields map[string]json.RawMessage) (string, []apierr.Detail) {
	raw, ok := fields["start_url"]
	if !ok {
		return "", []apierr.Detail{{Field: "start_url", Reason: "is required"}}
	}
	var s string
	if err := decodeStrictString(raw, &s); err != nil {
		return "", []apierr.Detail{{Field: "start_url", Reason: "must be a string"}}
	}
	validated, err := ValidateStartURL(s)
	if err != nil {
		return "", []apierr.Detail{{Field: "start_url", Reason: err.Error()}}
	}
	return validated, nil
}

// ValidateStartURL validates start_url according to the project-lifecycle spec.
// Returned errors never include userinfo/passwords from the input URL.
func ValidateStartURL(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("is required")
	}
	if len(raw) > maxStartURLLen {
		return "", fmt.Errorf("must not exceed %d characters", maxStartURLLen)
	}
	for _, r := range raw {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", errors.New("must not contain whitespace or control characters")
		}
	}

	u, err := url.Parse(raw)
	if err != nil {
		// Never embed raw URL or url.Error (which includes the URL and potential password).
		return "", errors.New("must be a valid absolute http or https URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("scheme must be http or https")
	}
	if u.User != nil {
		return "", errors.New("must not contain userinfo")
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("host is required")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", errors.New("port must be between 1 and 65535")
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return "", errors.New("IP address with zone is not allowed")
		}
	} else {
		if _, err := normalizeDNSHostname(host); err != nil {
			return "", errors.New("host must be a valid DNS hostname or IP literal")
		}
	}

	return raw, nil
}

func validateAllowedDomainsField(fields map[string]json.RawMessage) ([]string, []HostPattern, []apierr.Detail) {
	raw, ok := fields["allowed_api_domains"]
	if !ok {
		return nil, nil, []apierr.Detail{{Field: "allowed_api_domains", Reason: "is required"}}
	}
	items, err := decodeStrictStringSlice(raw)
	if err != nil {
		return nil, nil, []apierr.Detail{{Field: "allowed_api_domains", Reason: "must be an array of strings"}}
	}
	return ParseAllowedAPIDomains(items)
}

// ParseAllowedAPIDomains validates, normalizes, and deduplicates allowed_api_domains.
func ParseAllowedAPIDomains(items []string) ([]string, []HostPattern, []apierr.Detail) {
	if len(items) < minAllowedDomains || len(items) > maxAllowedDomains {
		return nil, nil, []apierr.Detail{{
			Field:  "allowed_api_domains",
			Reason: fmt.Sprintf("must contain between %d and %d entries", minAllowedDomains, maxAllowedDomains),
		}}
	}

	var details []apierr.Detail
	seen := make(map[string]struct{}, len(items))
	domains := make([]string, 0, len(items))
	patterns := make([]HostPattern, 0, len(items))

	for i, item := range items {
		pat, err := ParseHostPattern(item)
		if err != nil {
			details = append(details, apierr.Detail{
				Field:  fmt.Sprintf("allowed_api_domains[%d]", i),
				Reason: err.Error(),
			})
			continue
		}
		if _, dup := seen[pat.Value]; dup {
			continue
		}
		seen[pat.Value] = struct{}{}
		domains = append(domains, pat.Value)
		patterns = append(patterns, pat)
	}

	if len(details) > 0 {
		return nil, nil, details
	}
	return domains, patterns, nil
}

func validateInternalCIDRsField(fields map[string]json.RawMessage) ([]string, []netip.Prefix, []apierr.Detail) {
	raw, ok := fields["allowed_internal_cidrs"]
	if !ok {
		return []string{}, []netip.Prefix{}, nil
	}
	items, err := decodeStrictStringSlice(raw)
	if err != nil {
		return nil, nil, []apierr.Detail{{Field: "allowed_internal_cidrs", Reason: "must be an array of strings"}}
	}
	return ParseInternalCIDRs(items)
}

// ParseInternalCIDRs validates, masks host bits, and deduplicates allowed_internal_cidrs.
func ParseInternalCIDRs(items []string) ([]string, []netip.Prefix, []apierr.Detail) {
	if len(items) > maxInternalCIDRs {
		return nil, nil, []apierr.Detail{{
			Field:  "allowed_internal_cidrs",
			Reason: fmt.Sprintf("must contain at most %d entries", maxInternalCIDRs),
		}}
	}

	var details []apierr.Detail
	seen := make(map[string]struct{}, len(items))
	cidrs := make([]string, 0, len(items))
	prefixes := make([]netip.Prefix, 0, len(items))

	for i, item := range items {
		if item == "" || strings.TrimSpace(item) != item {
			details = append(details, apierr.Detail{
				Field:  fmt.Sprintf("allowed_internal_cidrs[%d]", i),
				Reason: "must be a valid IPv4 or IPv6 CIDR",
			})
			continue
		}
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			details = append(details, apierr.Detail{
				Field:  fmt.Sprintf("allowed_internal_cidrs[%d]", i),
				Reason: "must be a valid IPv4 or IPv6 CIDR with prefix length",
			})
			continue
		}
		if prefix.Bits() == 0 {
			details = append(details, apierr.Detail{
				Field:  fmt.Sprintf("allowed_internal_cidrs[%d]", i),
				Reason: "prefix length 0 is not allowed",
			})
			continue
		}
		masked := prefix.Masked()
		norm := masked.String()
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		cidrs = append(cidrs, norm)
		prefixes = append(prefixes, masked)
	}

	if len(details) > 0 {
		return nil, nil, details
	}
	return cidrs, prefixes, nil
}

func validateRateLimitField(fields map[string]json.RawMessage) (float64, []apierr.Detail) {
	raw, ok := fields["rate_limit_rps"]
	if !ok {
		return defaultRateLimitRPS, nil
	}
	numStr, err := extractJSONNumberToken(raw)
	if err != nil {
		return 0, []apierr.Detail{{Field: "rate_limit_rps", Reason: "must be a number"}}
	}
	v, err := strconv.ParseFloat(numStr, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < minRateLimitRPS || v > maxRateLimitRPS {
		return 0, []apierr.Detail{{
			Field:  "rate_limit_rps",
			Reason: fmt.Sprintf("must be between %.1f and %.0f", minRateLimitRPS, maxRateLimitRPS),
		}}
	}
	return v, nil
}

func validateIntField(fields map[string]json.RawMessage, key string, defaultVal, minVal, maxVal int) (int, []apierr.Detail) {
	raw, ok := fields[key]
	if !ok {
		return defaultVal, nil
	}
	numStr, err := extractJSONNumberToken(raw)
	if err != nil {
		return 0, []apierr.Detail{{Field: key, Reason: "must be an integer"}}
	}
	v, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil {
		return 0, []apierr.Detail{{Field: key, Reason: "must be an integer"}}
	}
	if v < int64(minVal) || v > int64(maxVal) {
		return 0, []apierr.Detail{{
			Field:  key,
			Reason: fmt.Sprintf("must be between %d and %d", minVal, maxVal),
		}}
	}
	return int(v), nil
}

func decodeStrictString(raw json.RawMessage, dst *string) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return errors.New("not a string")
	}
	return json.Unmarshal(trimmed, dst)
}

func decodeStrictStringSlice(raw json.RawMessage) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, errors.New("not an array")
	}
	var rawItems []json.RawMessage
	if err := json.Unmarshal(trimmed, &rawItems); err != nil {
		return nil, err
	}
	out := make([]string, len(rawItems))
	for i, item := range rawItems {
		if err := decodeStrictString(item, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func extractJSONNumberToken(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", errors.New("empty")
	}
	// JSON numbers must start with '-' or '0'..'9' (rejects strings, booleans, null, arrays, objects).
	first := trimmed[0]
	if first != '-' && (first < '0' || first > '9') {
		return "", errors.New("not a number")
	}
	var num json.Number
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&num); err != nil {
		return "", err
	}
	return num.String(), nil
}
