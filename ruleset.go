package socks5

import (
	"context"
	"net"
	"net/netip"
)

// RuleSet is used to provide custom rules to allow or prohibit actions.
type RuleSet interface {
	Allow(ctx context.Context, req *Request) (context.Context, bool)
}

// PermitAll returns a RuleSet which allows all types of connections.
func PermitAll() RuleSet {
	return &PermitCommand{
		EnableConnect:   true,
		EnableBind:      true,
		EnableAssociate: true,
	}
}

// PermitNone returns a RuleSet which disallows all types of connections.
func PermitNone() RuleSet {
	return &PermitCommand{
		EnableConnect:   false,
		EnableBind:      false,
		EnableAssociate: false,
	}
}

// PermitCommand is an implementation of the RuleSet which
// enables filtering supported commands.
type PermitCommand struct {
	EnableConnect   bool
	EnableBind      bool
	EnableAssociate bool
}

// Allow checks whether the requested command is permitted.
func (p *PermitCommand) Allow(ctx context.Context, req *Request) (context.Context, bool) {
	switch req.Command {
	case CommandConnect:
		return ctx, p.EnableConnect
	case CommandBind:
		return ctx, p.EnableBind
	case CommandAssociate:
		return ctx, p.EnableAssociate
	}

	return ctx, false
}

var specialIPPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // RFC 1122 "this network"
	netip.MustParsePrefix("100.64.0.0/10"),  // RFC 6598 Shared Address Space (CGNAT)
	netip.MustParsePrefix("192.0.0.0/24"),   // RFC 6890 IETF Protocol Assignments
	netip.MustParsePrefix("198.18.0.0/15"),  // RFC 2544 Benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),    // RFC 1112 Reserved / Broadcast
	netip.MustParsePrefix("100::/64"),       // RFC 6666 Discard-Only
	netip.MustParsePrefix("64:ff9b::/96"),   // RFC 6052 NAT64 Well-Known Prefix
	netip.MustParsePrefix("64:ff9b:1::/48"), // RFC 8215 Local-Use NAT64
	netip.MustParsePrefix("::/96"),          // RFC 4291 deprecated IPv4-compatible IPv6
	netip.MustParsePrefix("fec0::/10"),      // RFC 3879 deprecated site-local
	netip.MustParsePrefix("2001:2::/48"),    // RFC 5180 Benchmarking
	netip.MustParsePrefix("2001:db8::/32"),  // RFC 3849 Documentation
}

// sixToFourPrefix is the RFC 3056 6to4 prefix, which embeds an IPv4 address.
var sixToFourPrefix = netip.MustParsePrefix("2002::/16")

// teredoPrefix is the RFC 4380 Teredo prefix, which embeds two IPv4 addresses.
var teredoPrefix = netip.MustParsePrefix("2001::/32")

// IsPrivateOrSpecialIP reports whether ip is a loopback, private, link-local,
// multicast, unspecified, CGNAT, NAT64, or other non-publicly-routable address.
func IsPrivateOrSpecialIP(ip net.IP) bool {
	if len(ip) == 0 {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	for _, prefix := range specialIPPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	// A 6to4 address routes to its embedded IPv4 address; apply the same checks to it.
	if sixToFourPrefix.Contains(addr) {
		b := addr.As16()
		return IsPrivateOrSpecialIP(net.IPv4(b[2], b[3], b[4], b[5]))
	}
	// A Teredo address embeds the Teredo server IPv4 and the client's
	// (bit-inverted) mapped IPv4; reject it if either is private or special.
	if teredoPrefix.Contains(addr) {
		b := addr.As16()
		return IsPrivateOrSpecialIP(net.IPv4(b[4], b[5], b[6], b[7])) ||
			IsPrivateOrSpecialIP(net.IPv4(^b[12], ^b[13], ^b[14], ^b[15]))
	}
	return false
}

// DenyPrivateIPs wraps next (or PermitAll if next is nil) and rejects requests
// targeting private, loopback, link-local (e.g. cloud metadata), multicast,
// CGNAT, or unresolved destinations to mitigate SSRF attacks.
func DenyPrivateIPs(next RuleSet) RuleSet {
	if next == nil {
		next = PermitAll()
	}
	return &denyPrivateIPsRule{next: next}
}

type denyPrivateIPsRule struct {
	next RuleSet
}

func (d *denyPrivateIPsRule) Allow(ctx context.Context, req *Request) (context.Context, bool) {
	ctx, ok := d.next.Allow(ctx, req)
	if !ok {
		return ctx, false
	}

	// During the initial UDP ASSOCIATE TCP handshake, DestAddr carries the
	// client's expected source address (commonly 0.0.0.0:0), not a remote
	// target. Actual UDP datagram destinations are checked individually.
	if req.IsAssociateHandshake() {
		return ctx, true
	}

	dest := req.RealDestAddr()
	if dest == nil || len(dest.IP) == 0 || IsPrivateOrSpecialIP(dest.IP) {
		return ctx, false
	}
	return ctx, true
}
