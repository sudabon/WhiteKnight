package transport

import (
	"net/netip"
)

// IP categories, from least to most restrictive.
const (
	ipExternal      = "external"
	ipInternal      = "internal"
	ipMetadata      = "metadata"
	ipAlwaysBlocked = "always_blocked"
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

var (
	// alwaysBlocked can never be allowed by configuration.
	alwaysBlocked = mustPrefixes(
		"0.0.0.0/8", "::/128",
		"224.0.0.0/4", "ff00::/8",
		"255.255.255.255/32",
	)
	// internalRanges are blocked unless covered by allowed_internal_cidrs.
	internalRanges = mustPrefixes(
		"127.0.0.0/8", "::1/128",
		"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"fc00::/7", "fec0::/10",
		"169.254.0.0/16", "fe80::/10",
		"100.64.0.0/10",
		"192.0.0.0/24",
		"198.18.0.0/15",
		"240.0.0.0/4",
		"2001::/32", // Teredo
	)
	// metadataAddrs are allowed only by an explicit single-address entry.
	metadataAddrs = []netip.Addr{
		netip.MustParseAddr("169.254.169.254"),
		netip.MustParseAddr("fd00:ec2::254"),
		netip.MustParseAddr("100.100.100.200"),
	}

	prefix4in6     = netip.MustParsePrefix("::ffff:0:0/96")
	prefixNAT64    = netip.MustParsePrefix("64:ff9b::/96")
	prefixNAT64Loc = netip.MustParsePrefix("64:ff9b:1::/48")
	prefix6to4     = netip.MustParsePrefix("2002::/16")
)

// ipVerdict is the classification of one address against allowed_internal_cidrs.
type ipVerdict struct {
	Allowed     bool
	Category    string
	MatchedCIDR string // the allowed_internal_cidrs entry that permitted an internal address
}

func severity(category string) int {
	switch category {
	case ipAlwaysBlocked:
		return 3
	case ipMetadata, ipInternal:
		return 2
	default:
		return 0
	}
}

// classifyIP applies the internal-destination table: always-blocked ranges,
// embedded IPv4 expansion, metadata addresses (single-address entries only),
// internal ranges (allowed by CIDR), and everything else as external.
func classifyIP(addr netip.Addr, allowed []netip.Prefix) ipVerdict {
	addr = addr.WithZone("")
	if !addr.IsValid() {
		return ipVerdict{Category: ipAlwaysBlocked}
	}
	for _, p := range alwaysBlocked {
		if p.Contains(addr) {
			return ipVerdict{Category: ipAlwaysBlocked}
		}
	}
	if candidates := embeddedIPv4(addr); len(candidates) > 0 {
		return combine(candidates, allowed)
	}
	for _, m := range metadataAddrs {
		if addr == m {
			for _, p := range allowed {
				if p.Bits() == addr.BitLen() && p.Addr() == addr {
					return ipVerdict{Allowed: true, Category: ipMetadata, MatchedCIDR: p.String()}
				}
			}
			return ipVerdict{Category: ipMetadata}
		}
	}
	for _, r := range internalRanges {
		if !r.Contains(addr) {
			continue
		}
		for _, p := range allowed {
			if p.Contains(addr) {
				return ipVerdict{Allowed: true, Category: ipInternal, MatchedCIDR: p.String()}
			}
		}
		return ipVerdict{Category: ipInternal}
	}
	return ipVerdict{Allowed: true, Category: ipExternal}
}

// combine classifies every embedded IPv4 candidate and keeps the most restrictive result.
func combine(candidates []netip.Addr, allowed []netip.Prefix) ipVerdict {
	var worst ipVerdict
	for i, c := range candidates {
		v := classifyIP(c, allowed)
		if i == 0 || !v.Allowed && worst.Allowed || v.Allowed == worst.Allowed && severity(v.Category) > severity(worst.Category) {
			worst = v
		}
	}
	return worst
}

// embeddedIPv4 returns the IPv4 addresses embedded in IPv4-mapped, NAT64, and
// 6to4 IPv6 addresses. For the local-use NAT64 prefix every RFC 6052 position
// that fits inside the /48 is considered.
func embeddedIPv4(addr netip.Addr) []netip.Addr {
	if !addr.Is6() {
		return nil
	}
	b := addr.As16()
	v4 := func(a, b2, c, d byte) netip.Addr { return netip.AddrFrom4([4]byte{a, b2, c, d}) }
	switch {
	case prefix4in6.Contains(addr), prefixNAT64.Contains(addr):
		return []netip.Addr{v4(b[12], b[13], b[14], b[15])}
	case prefixNAT64Loc.Contains(addr):
		return []netip.Addr{
			v4(b[6], b[7], b[9], b[10]),    // /48
			v4(b[7], b[9], b[10], b[11]),   // /56
			v4(b[9], b[10], b[11], b[12]),  // /64
			v4(b[12], b[13], b[14], b[15]), // /96
		}
	case prefix6to4.Contains(addr):
		return []netip.Addr{v4(b[2], b[3], b[4], b[5])}
	}
	return nil
}
