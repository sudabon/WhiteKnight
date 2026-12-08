package transport

import (
	"net/netip"
	"testing"
)

func TestIPClass_Table(t *testing.T) {
	cases := []struct {
		ip       string
		allowed  []string
		ok       bool
		category string
		matched  string
	}{
		// Always blocked, regardless of configuration.
		{ip: "0.0.0.0", category: ipAlwaysBlocked},
		{ip: "0.0.0.0", allowed: []string{"0.0.0.0/0"}, category: ipAlwaysBlocked},
		{ip: "0.1.2.3", allowed: []string{"0.0.0.0/8"}, category: ipAlwaysBlocked},
		{ip: "::", allowed: []string{"::/0"}, category: ipAlwaysBlocked},
		{ip: "224.0.0.1", allowed: []string{"224.0.0.0/4"}, category: ipAlwaysBlocked},
		{ip: "ff02::1", allowed: []string{"ff00::/8"}, category: ipAlwaysBlocked},
		{ip: "255.255.255.255", allowed: []string{"240.0.0.0/4"}, category: ipAlwaysBlocked},
		// Internal ranges, blocked by default.
		{ip: "127.0.0.1", category: ipInternal},
		{ip: "::1", category: ipInternal},
		{ip: "10.1.2.3", category: ipInternal},
		{ip: "172.16.5.4", category: ipInternal},
		{ip: "172.31.255.255", category: ipInternal},
		{ip: "192.168.1.1", category: ipInternal},
		{ip: "fd12:3456::1", category: ipInternal},
		{ip: "fec0::1", category: ipInternal},
		{ip: "169.254.1.1", category: ipInternal},
		{ip: "fe80::1", category: ipInternal},
		{ip: "100.64.0.1", category: ipInternal},
		{ip: "192.0.0.8", category: ipInternal},
		{ip: "198.18.0.1", category: ipInternal},
		{ip: "240.0.0.1", category: ipInternal},
		{ip: "2001:0:4136:e378::1", category: ipInternal}, // Teredo
		// Internal ranges allowed by CIDR.
		{ip: "127.0.0.1", allowed: []string{"127.0.0.0/8"}, ok: true, category: ipInternal, matched: "127.0.0.0/8"},
		{ip: "127.0.0.1", allowed: []string{"127.0.0.1/32"}, ok: true, category: ipInternal, matched: "127.0.0.1/32"},
		{ip: "127.0.0.2", allowed: []string{"127.0.0.1/32"}, category: ipInternal},
		{ip: "10.9.9.9", allowed: []string{"10.0.0.0/8"}, ok: true, category: ipInternal, matched: "10.0.0.0/8"},
		{ip: "::1", allowed: []string{"::1/128"}, ok: true, category: ipInternal, matched: "::1/128"},
		// Metadata: only an explicit single address allows it.
		{ip: "169.254.169.254", category: ipMetadata},
		{ip: "169.254.169.254", allowed: []string{"169.254.0.0/16"}, category: ipMetadata},
		{ip: "169.254.169.254", allowed: []string{"169.254.169.254/32"}, ok: true, category: ipMetadata, matched: "169.254.169.254/32"},
		{ip: "100.100.100.200", allowed: []string{"100.64.0.0/10"}, category: ipMetadata},
		{ip: "fd00:ec2::254", allowed: []string{"fc00::/7"}, category: ipMetadata},
		{ip: "fd00:ec2::254", allowed: []string{"fd00:ec2::254/128"}, ok: true, category: ipMetadata, matched: "fd00:ec2::254/128"},
		// Embedded IPv4 is expanded and re-evaluated.
		{ip: "::ffff:127.0.0.1", category: ipInternal},
		{ip: "::ffff:127.0.0.1", allowed: []string{"127.0.0.0/8"}, ok: true, category: ipInternal, matched: "127.0.0.0/8"},
		{ip: "::ffff:169.254.169.254", allowed: []string{"169.254.0.0/16"}, category: ipMetadata},
		{ip: "::ffff:0.0.0.0", allowed: []string{"0.0.0.0/0"}, category: ipAlwaysBlocked},
		{ip: "::ffff:203.0.113.10", ok: true, category: ipExternal},
		{ip: "64:ff9b::7f00:1", category: ipInternal},
		{ip: "64:ff9b::a9fe:a9fe", category: ipMetadata},
		{ip: "64:ff9b::cb00:710a", ok: true, category: ipExternal},
		// Local-use NAT64: every RFC 6052 position is evaluated and the most
		// restrictive result wins (here another position decodes to 0.0.0.0).
		{ip: "64:ff9b:1::7f00:1", category: ipAlwaysBlocked},
		{ip: "64:ff9b:1:7f00:1::", category: ipAlwaysBlocked},
		{ip: "64:ff9b:1:cb5d:5d:5d5d:5d5d:5d5d", ok: true, category: ipExternal}, // every position external
		{ip: "64:ff9b:1:cb0a:5d:5d5d:5d5d:5d5d", category: ipInternal},           // only the /56 position is 10.93.93.93

		{ip: "2002:7f00:1::1", category: ipInternal},
		{ip: "2002:cb00:710a::1", ok: true, category: ipExternal},
		// Documentation ranges are external.
		{ip: "203.0.113.10", ok: true, category: ipExternal},
		{ip: "192.0.2.1", ok: true, category: ipExternal},
		{ip: "198.51.100.7", ok: true, category: ipExternal},
		{ip: "2001:db8::1", ok: true, category: ipExternal},
		{ip: "93.184.216.34", ok: true, category: ipExternal},
		{ip: "2606:4700::1111", ok: true, category: ipExternal},
	}
	for _, tc := range cases {
		allowed := make([]netip.Prefix, 0, len(tc.allowed))
		for _, a := range tc.allowed {
			allowed = append(allowed, netip.MustParsePrefix(a).Masked())
		}
		got := classifyIP(netip.MustParseAddr(tc.ip), allowed)
		if got.Allowed != tc.ok || got.Category != tc.category || got.MatchedCIDR != tc.matched {
			t.Errorf("classifyIP(%s, %v) = %+v, want allowed=%v category=%s matched=%q", tc.ip, tc.allowed, got, tc.ok, tc.category, tc.matched)
		}
	}
}

func TestIPClass_ZoneIgnored(t *testing.T) {
	if v := classifyIP(netip.MustParseAddr("fe80::1%en0"), nil); v.Allowed || v.Category != ipInternal {
		t.Fatalf("zoned link-local = %+v", v)
	}
}
