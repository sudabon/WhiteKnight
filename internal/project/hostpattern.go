package project

import (
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/net/publicsuffix"
)

const (
	maxHostnameLen = 253
	maxLabelLen    = 63
)

// HostPatternKind classifies a validated allowlist entry.
type HostPatternKind string

const (
	HostPatternExact  HostPatternKind = "exact"
	HostPatternSuffix HostPatternKind = "suffix"
	HostPatternIP     HostPatternKind = "ip"
)

// HostPattern represents a parsed and normalized entry in allowed_api_domains.
// Downstream capabilities (such as scope-gate) reuse this type for matching so
// validation and enforcement never diverge.
type HostPattern struct {
	Kind  HostPatternKind
	Value string
}

// String returns the canonical normalized string representation of the pattern.
func (p HostPattern) String() string {
	return p.Value
}

// ParseHostPattern validates and normalizes a single allowed_api_domains entry.
func ParseHostPattern(raw string) (HostPattern, error) {
	if raw == "" {
		return HostPattern{}, errors.New("must not be empty")
	}
	if hasDisallowedHostChars(raw) {
		return HostPattern{}, errors.New("must be a bare host, wildcard suffix, or IP literal without scheme, port, path, userinfo, or whitespace")
	}

	if strings.Contains(raw, "*") {
		return parseSuffixPattern(raw)
	}

	if addr, err := netip.ParseAddr(raw); err == nil {
		if addr.Zone() != "" {
			return HostPattern{}, errors.New("IP address with zone is not allowed")
		}
		return HostPattern{
			Kind:  HostPatternIP,
			Value: addr.String(),
		}, nil
	}

	// Reject strings with colons that were not valid bare IPv6 literals (e.g. host:port or zoned IP).
	if strings.Contains(raw, ":") {
		return HostPattern{}, errors.New("must not include port or invalid IPv6 literal")
	}

	host, err := normalizeDNSHostname(raw)
	if err != nil {
		return HostPattern{}, err
	}
	return HostPattern{
		Kind:  HostPatternExact,
		Value: host,
	}, nil
}

func parseSuffixPattern(raw string) (HostPattern, error) {
	if !strings.HasPrefix(raw, "*.") {
		return HostPattern{}, errors.New("wildcard must be a leading '*.' suffix")
	}
	rest := raw[2:]
	if rest == "" || strings.Contains(rest, "*") {
		return HostPattern{}, errors.New("wildcard may only appear once as leading '*.'")
	}
	if strings.Contains(rest, ":") {
		return HostPattern{}, errors.New("wildcard cannot be combined with IP addresses or ports")
	}
	if _, err := netip.ParseAddr(strings.TrimSuffix(rest, ".")); err == nil {
		return HostPattern{}, errors.New("wildcard cannot be combined with an IP address")
	}

	host, err := normalizeDNSHostname(rest)
	if err != nil {
		return HostPattern{}, err
	}
	if strings.Count(host, ".") < 1 {
		return HostPattern{}, errors.New("wildcard suffix must have at least two labels")
	}
	if ps, _ := publicsuffix.PublicSuffix(host); ps == host {
		return HostPattern{}, errors.New("wildcard suffix must not be a public suffix")
	}

	return HostPattern{
		Kind:  HostPatternSuffix,
		Value: "*." + host,
	}, nil
}

func hasDisallowedHostChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f {
			return true
		}
		switch c {
		case '/', '?', '#', '@', '[', ']':
			return true
		}
	}
	return false
}

// normalizeDNSHostname lowercases s, strips a single trailing dot, and enforces
// RFC 1123 LDH label rules (1..63 chars per label, no leading/trailing '-', total <= 253).
func normalizeDNSHostname(raw string) (string, error) {
	s := strings.ToLower(raw)
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > maxHostnameLen {
		return "", errors.New("hostname length must be between 1 and 253 characters")
	}

	labels := strings.Split(s, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > maxLabelLen {
			return "", errors.New("each hostname label must be 1 to 63 characters")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("hostname label must not start or end with a hyphen")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isLower := c >= 'a' && c <= 'z'
			isDigit := c >= '0' && c <= '9'
			if !isLower && !isDigit && c != '-' {
				return "", errors.New("hostname labels must contain only ASCII letters, digits, and hyphens")
			}
		}
	}
	return s, nil
}
