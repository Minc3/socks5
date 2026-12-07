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

var (
	prefixIPv4Compat     = netip.MustParsePrefix("::/96")           // RFC 4291 deprecated IPv4-compatible IPv6 (includes :: and ::1)
	prefixSIIT           = netip.MustParsePrefix("::ffff:0:0:0/96") // RFC 2765 SIIT IPv4-translated
	prefixNAT64WellKnown = netip.MustParsePrefix("64:ff9b::/96")    // RFC 6052 NAT64 Well-Known Prefix
	prefixNAT64Local     = netip.MustParsePrefix("64:ff9b:1::/48")  // RFC 8215 Local-Use NAT64
	prefixDiscardOnly    = netip.MustParsePrefix("100::/64")        // RFC 6666 Discard-Only
	prefixBenchmark6     = netip.MustParsePrefix("2001:2::/48")     // RFC 5180 Benchmarking
	prefixORCHID         = netip.MustParsePrefix("2001:10::/28")    // RFC 4843 Deprecated ORCHID
	prefixORCHIDv2       = netip.MustParsePrefix("2001:20::/28")    // RFC 7343 ORCHIDv2
	prefixDoc6           = netip.MustParsePrefix("2001:db8::/32")   // RFC 3849 Documentation
	prefixDoc6New        = netip.MustParsePrefix("3fff::/20")       // RFC 9637 Documentation
	teredoPrefix         = netip.MustParsePrefix("2001::/32")       // RFC 4380 Teredo (embeds two IPv4s)
)

// isPrivateOrSpecialIPv4 checks IPv4 private, loopback, link-local, multicast,
// CGNAT, documentation, benchmarking, and reserved ranges directly on the 4 octets.
func isPrivateOrSpecialIPv4(b [4]byte) bool {
	switch b[0] {
	case 0: // 0.0.0.0/8 (RFC 1122 "this network" / unspecified)
		return true
	case 10: // 10.0.0.0/8 (RFC 1918)
		return true
	case 100: // 100.64.0.0/10 (RFC 6598 CGNAT)
		return b[1]&0xc0 == 64
	case 127: // 127.0.0.0/8 (RFC 1122 loopback)
		return true
	case 169: // 169.254.0.0/16 (RFC 3927 link-local / cloud metadata)
		return b[1] == 254
	case 172: // 172.16.0.0/12 (RFC 1918)
		return b[1]&0xf0 == 16
	case 192:
		if b[1] == 168 { // 192.168.0.0/16 (RFC 1918)
			return true
		}
		if b[1] == 0 && (b[2] == 0 || b[2] == 2) { // 192.0.0.0/24 (RFC 6890), 192.0.2.0/24 (TEST-NET-1)
			return true
		}
		if b[1] == 88 && b[2] == 99 { // 192.88.99.0/24 (RFC 7526 deprecated 6to4 relay anycast)
			return true
		}
		return false
	case 198:
		if b[1]&0xfe == 18 { // 198.18.0.0/15 (RFC 2544 benchmarking)
			return true
		}
		if b[1] == 51 && b[2] == 100 { // 198.51.100.0/24 (RFC 5737 TEST-NET-2)
			return true
		}
		return false
	case 203: // 203.0.113.0/24 (RFC 5737 TEST-NET-3)
		return b[1] == 0 && b[2] == 113
	default:
		// 224.0.0.0/4 multicast + 240.0.0.0/4 reserved / 255.255.255.255 broadcast
		return b[0] >= 224
	}
}

func isPrivateOrSpecialAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return isPrivateOrSpecialIPv4(addr.As4())
	}

	b := addr.As16()
	if b[0] >= 0xfc {
		// fc00::/7 (ULA private), fe80::/10 (link-local), fec0::/10 (deprecated site-local), ff00::/8 (multicast)
		return b[0] == 0xff || b[0]&0xfe == 0xfc || (b[0] == 0xfe && b[1]&0x80 != 0)
	}

	switch uint16(b[0])<<8 | uint16(b[1]) {
	case 0x0000:
		return prefixIPv4Compat.Contains(addr) || prefixSIIT.Contains(addr)
	case 0x0064:
		return prefixNAT64WellKnown.Contains(addr) || prefixNAT64Local.Contains(addr)
	case 0x0100:
		return prefixDiscardOnly.Contains(addr)
	case 0x2001:
		// A Teredo address embeds the Teredo server IPv4 and the client's
		// (bit-inverted) mapped IPv4; reject it if either is private or special.
		if teredoPrefix.Contains(addr) {
			return isPrivateOrSpecialIPv4([4]byte{b[4], b[5], b[6], b[7]}) ||
				isPrivateOrSpecialIPv4([4]byte{^b[12], ^b[13], ^b[14], ^b[15]})
		}
		return prefixBenchmark6.Contains(addr) ||
			prefixORCHID.Contains(addr) ||
			prefixORCHIDv2.Contains(addr) ||
			prefixDoc6.Contains(addr)
	case 0x2002:
		// RFC 3056 6to4 embeds an IPv4 address in bytes 2..5.
		return isPrivateOrSpecialIPv4([4]byte{b[2], b[3], b[4], b[5]})
	case 0x3fff:
		return prefixDoc6New.Contains(addr)
	case 0x5f00:
		// RFC 9602 SRv6 SIDs (5f00::/16)
		return true
	default:
		return false
	}
}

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
	return isPrivateOrSpecialAddr(addr)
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
