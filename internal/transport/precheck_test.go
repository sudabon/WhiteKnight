package transport

import (
	"net/netip"
	"net/url"
	"testing"
)

func mustScope(t *testing.T, domains, cidrs []string) Scope {
	t.Helper()
	s, err := NewScope(domains, cidrs)
	if err != nil {
		t.Fatalf("NewScope: %v", err)
	}
	return s
}

func TestPrecheck_Table(t *testing.T) {
	exact := []string{"api.example.com"}
	suffix := []string{"*.example.com"}
	cases := []struct {
		name      string
		domains   []string
		cidrs     []string
		url       string
		allowed   bool
		reason    string
		host      string
		matched   string
		ipLiteral bool
	}{
		{name: "exact match", domains: exact, url: "https://api.example.com/v1/users", allowed: true, host: "api.example.com", matched: "api.example.com"},
		{name: "exact does not match subdomain", domains: exact, url: "https://x.api.example.com/", reason: ReasonHostNotAllowed, host: "x.api.example.com"},
		{name: "multi-level subdomain", domains: suffix, url: "https://a.b.example.com/", allowed: true, host: "a.b.example.com", matched: "*.example.com"},
		{name: "suffix one level", domains: suffix, url: "https://a.example.com/", allowed: true, host: "a.example.com", matched: "*.example.com"},
		{name: "suffix does not match apex", domains: suffix, url: "https://example.com/", reason: ReasonHostNotAllowed, host: "example.com"},
		{name: "suffix does not match badexample", domains: suffix, url: "https://badexample.com/", reason: ReasonHostNotAllowed, host: "badexample.com"},
		{name: "uppercase and trailing dot", domains: exact, url: "https://API.Example.com./v1/users", allowed: true, host: "api.example.com", matched: "api.example.com"},
		{name: "IDN to punycode", domains: []string{"xn--bcher-kva.example"}, url: "https://BÜCHER.example/x", allowed: true, host: "xn--bcher-kva.example", matched: "xn--bcher-kva.example"},
		{name: "IDN not in allowlist", domains: exact, url: "https://аpi.example.com/", reason: ReasonHostNotAllowed, host: "xn--pi-6kc.example.com"},
		{name: "port ignored", domains: exact, url: "https://api.example.com:8443/", allowed: true, host: "api.example.com", matched: "api.example.com"},
		{name: "http allowed", domains: exact, url: "http://api.example.com/", allowed: true, host: "api.example.com", matched: "api.example.com"},
		{name: "ftp rejected", domains: exact, url: "ftp://api.example.com/x", reason: ReasonSchemeNotAllowed},
		{name: "file rejected", domains: exact, url: "file:///etc/passwd", reason: ReasonSchemeNotAllowed},
		{name: "no scheme rejected", domains: exact, url: "api.example.com/x", reason: ReasonSchemeNotAllowed},
		{name: "userinfo rejected", domains: exact, url: "https://user:pw@api.example.com/", reason: ReasonInvalidURL},
		{name: "user only rejected", domains: exact, url: "https://user@api.example.com/", reason: ReasonInvalidURL},
		{name: "empty host rejected", domains: exact, url: "https:///path", reason: ReasonInvalidURL},
		{name: "opaque rejected", domains: exact, url: "https:api.example.com", reason: ReasonInvalidURL},
		{name: "bad port rejected", domains: exact, url: "https://api.example.com:99999/", reason: ReasonInvalidURL},
		{name: "unparseable rejected", domains: exact, url: "https://api.example.com/%zz\x7f", reason: ReasonInvalidURL},
		{name: "zoned IPv6 rejected", domains: []string{"fe80::1"}, url: "http://[fe80::1%25en0]/", reason: ReasonInvalidURL},
		{name: "IP literal allowed", domains: []string{"203.0.113.10"}, url: "http://203.0.113.10:8080/", allowed: true, host: "203.0.113.10", matched: "203.0.113.10", ipLiteral: true},
		{name: "IP literal not in allowlist", domains: exact, url: "http://203.0.113.10/", reason: ReasonHostNotAllowed, host: "203.0.113.10", ipLiteral: true},
		{name: "mapped IPv6 literal unmapped", domains: []string{"203.0.113.10"}, url: "http://[::ffff:203.0.113.10]/", allowed: true, host: "203.0.113.10", matched: "203.0.113.10", ipLiteral: true},
		{name: "IPv6 literal", domains: []string{"2001:db8::1"}, url: "http://[2001:DB8::1]:80/", allowed: true, host: "2001:db8::1", matched: "2001:db8::1", ipLiteral: true},
		{name: "IP literal internal blocked", domains: []string{"127.0.0.1"}, url: "http://127.0.0.1/", reason: ReasonInternalAddressBlocked, host: "127.0.0.1", matched: "127.0.0.1", ipLiteral: true},
		{name: "IP literal internal allowed by CIDR", domains: []string{"127.0.0.1"}, cidrs: []string{"127.0.0.0/8"}, url: "http://127.0.0.1/", allowed: true, host: "127.0.0.1", matched: "127.0.0.1", ipLiteral: true},
		{name: "IP literal metadata blocked", domains: []string{"169.254.169.254"}, cidrs: []string{"169.254.0.0/16"}, url: "http://169.254.169.254/", reason: ReasonInternalAddressBlocked, host: "169.254.169.254", matched: "169.254.169.254", ipLiteral: true},
		{name: "fullwidth digits map to IP literal", domains: exact, url: "http://１２７．０．０．１/", reason: ReasonHostNotAllowed, host: "127.0.0.1", ipLiteral: true},
		{name: "hostname does not match IP entry", domains: []string{"203.0.113.10"}, url: "http://api.example.com/", reason: ReasonHostNotAllowed, host: "api.example.com"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := Precheck(mustScope(t, tc.domains, tc.cidrs), tc.url)
			if d.Allowed != tc.allowed || d.Reason != tc.reason {
				t.Fatalf("Precheck(%q) = allowed %v reason %q, want allowed %v reason %q", tc.url, d.Allowed, d.Reason, tc.allowed, tc.reason)
			}
			if tc.host != "" && d.Host != tc.host {
				t.Fatalf("host = %q, want %q", d.Host, tc.host)
			}
			if d.MatchedEntry != tc.matched {
				t.Fatalf("matched = %q, want %q", d.MatchedEntry, tc.matched)
			}
			if d.IP.IsValid() != tc.ipLiteral {
				t.Fatalf("ip literal = %v, want %v", d.IP, tc.ipLiteral)
			}
		})
	}
}

func TestPrecheck_NormalizedURL(t *testing.T) {
	scope := mustScope(t, []string{"api.example.com", "2001:db8::1"}, nil)
	cases := map[string]string{
		"https://API.Example.com./v1?x=1": "https://api.example.com/v1?x=1",
		"https://api.example.com:8443/":   "https://api.example.com:8443/",
		"HTTP://[2001:db8::1]/a":          "http://[2001:db8::1]/a",
	}
	for in, want := range cases {
		u, err := url.Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		d, normalized := checkURL(scope, u)
		if !d.Allowed || normalized.String() != want {
			t.Fatalf("checkURL(%q) = %+v %v, want %q", in, d, normalized, want)
		}
	}
}

func TestNewScope_InvalidEntries(t *testing.T) {
	if _, err := NewScope([]string{"https://api.example.com"}, nil); err == nil {
		t.Fatal("expected error for invalid domain entry")
	}
	if _, err := NewScope(nil, []string{"not-a-cidr"}); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
	s := mustScope(t, nil, []string{"10.1.2.3/8"})
	if s.internal[0] != netip.MustParsePrefix("10.0.0.0/8") {
		t.Fatalf("CIDR not masked: %v", s.internal)
	}
}
