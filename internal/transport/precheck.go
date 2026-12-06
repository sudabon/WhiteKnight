package transport

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"golang.org/x/net/idna"

	"github.com/sudabon/whiteknight/internal/project"
)

// Scope is a project's normalized allowlist and allowed internal CIDRs.
type Scope struct {
	exact    map[string]struct{}
	suffixes []string // "*.example.com"
	ips      map[netip.Addr]string
	internal []netip.Prefix
}

// NewScope normalizes allowed_api_domains entries (with the same parser that
// validates them at project creation) and allowed_internal_cidrs.
func NewScope(domains, internalCIDRs []string) (Scope, error) {
	s := Scope{
		exact: make(map[string]struct{}),
		ips:   make(map[netip.Addr]string),
	}
	for _, raw := range domains {
		p, err := project.ParseHostPattern(raw)
		if err != nil {
			return Scope{}, fmt.Errorf("transport: invalid allowed_api_domains entry %q: %w", raw, err)
		}
		switch p.Kind {
		case project.HostPatternExact:
			s.exact[p.Value] = struct{}{}
		case project.HostPatternSuffix:
			s.suffixes = append(s.suffixes, p.Value)
		case project.HostPatternIP:
			addr, err := netip.ParseAddr(p.Value)
			if err != nil {
				return Scope{}, fmt.Errorf("transport: invalid allowed_api_domains entry %q: %w", raw, err)
			}
			s.ips[addr.Unmap()] = p.Value
		}
	}
	for _, raw := range internalCIDRs {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return Scope{}, fmt.Errorf("transport: invalid allowed_internal_cidrs entry %q: %w", raw, err)
		}
		s.internal = append(s.internal, p.Masked())
	}
	return s, nil
}

// Decision is the result of checking a URL against a Scope without resolving it.
type Decision struct {
	Allowed bool
	// Reason is the denial reason code; empty when allowed.
	Reason string
	// Host is the normalized host (lowercase ASCII hostname or canonical IP).
	Host string
	// MatchedEntry is the allowed_api_domains entry that matched.
	MatchedEntry string
	// IP is set when the URL host is an IP literal.
	IP netip.Addr
	// MatchedCIDR is the internal CIDR that allowed an internal IP literal.
	MatchedCIDR string
}

// Precheck checks rawURL against scope using the same URL, allowlist, and
// (for IP literals) internal-address rules as sending. It never resolves names,
// opens connections, or records audit events.
func Precheck(scope Scope, rawURL string) Decision {
	u, err := url.Parse(rawURL)
	if err != nil {
		return Decision{Reason: ReasonInvalidURL}
	}
	d, _ := checkURL(scope, u)
	return d
}

// checkURL returns the decision and, when allowed, a copy of u whose host is
// the normalized host so TLS SNI and the Host header use the checked name.
func checkURL(scope Scope, u *url.URL) (Decision, *url.URL) {
	if u == nil {
		return Decision{Reason: ReasonInvalidURL}, nil
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return Decision{Reason: ReasonSchemeNotAllowed, Host: u.Hostname()}, nil
	}
	if u.Opaque != "" || u.User != nil || u.Host == "" {
		return Decision{Reason: ReasonInvalidURL, Host: u.Hostname()}, nil
	}
	port := u.Port()
	if port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return Decision{Reason: ReasonInvalidURL, Host: u.Hostname()}, nil
		}
	}
	host, ip, ok := normalizeHost(u.Hostname())
	if !ok {
		return Decision{Reason: ReasonInvalidURL, Host: u.Hostname()}, nil
	}

	d := Decision{Host: host, IP: ip}
	if ip.IsValid() {
		entry, found := scope.ips[ip]
		if !found {
			d.Reason = ReasonHostNotAllowed
			return d, nil
		}
		d.MatchedEntry = entry
		v := classifyIP(ip, scope.internal)
		if !v.Allowed {
			d.Reason = ReasonInternalAddressBlocked
			return d, nil
		}
		d.MatchedCIDR = v.MatchedCIDR
	} else {
		entry, found := scope.matchHost(host)
		if !found {
			d.Reason = ReasonHostNotAllowed
			return d, nil
		}
		d.MatchedEntry = entry
	}
	d.Allowed = true

	normalized := *u
	normalized.Scheme = scheme
	normalized.Host = joinHostPort(host, ip, port)
	return d, &normalized
}

func (s Scope) matchHost(host string) (string, bool) {
	if _, ok := s.exact[host]; ok {
		return host, true
	}
	for _, entry := range s.suffixes {
		// "*.example.com" matches "a.example.com" and "a.b.example.com", never
		// "example.com" or "badexample.com".
		if strings.HasSuffix(host, entry[1:]) {
			return entry, true
		}
	}
	return "", false
}

// normalizeHost lowercases, strips one trailing dot, converts IDNs to ASCII
// (Punycode), and canonicalizes IP literals (IPv4-mapped IPv6 is unmapped).
func normalizeHost(hostname string) (string, netip.Addr, bool) {
	if hostname == "" || strings.Contains(hostname, "%") {
		return "", netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(hostname); err == nil {
		addr = addr.Unmap()
		return addr.String(), addr, true
	}
	h := strings.TrimSuffix(strings.ToLower(hostname), ".")
	if h == "" {
		return "", netip.Addr{}, false
	}
	ascii, err := idna.Lookup.ToASCII(h)
	if err != nil {
		return "", netip.Addr{}, false
	}
	ascii = strings.TrimSuffix(ascii, ".")
	if ascii == "" || strings.HasSuffix(ascii, ".") {
		return "", netip.Addr{}, false
	}
	// IDNA mapping can turn look-alike characters into an IP literal.
	if addr, err := netip.ParseAddr(ascii); err == nil {
		addr = addr.Unmap()
		return addr.String(), addr, true
	}
	return ascii, netip.Addr{}, true
}

func joinHostPort(host string, ip netip.Addr, port string) string {
	if port != "" {
		return net.JoinHostPort(host, port)
	}
	if ip.Is6() {
		return "[" + host + "]"
	}
	return host
}
