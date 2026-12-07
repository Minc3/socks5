package socks5

import (
	"context"
	"net"
	"testing"
)

func TestPermitCommand(t *testing.T) {
	ctx := context.Background()
	r := &PermitCommand{EnableConnect: true, EnableBind: false, EnableAssociate: false}

	if _, ok := r.Allow(ctx, &Request{Command: CommandConnect}); !ok {
		t.Fatalf("expect connect")
	}

	if _, ok := r.Allow(ctx, &Request{Command: CommandBind}); ok {
		t.Fatalf("do not expect bind")
	}

	if _, ok := r.Allow(ctx, &Request{Command: CommandAssociate}); ok {
		t.Fatalf("do not expect associate")
	}
}

func TestDenyPrivateIPs(t *testing.T) {
	ctx := context.Background()
	rule := DenyPrivateIPs(PermitAll())

	deniedIPs := []string{
		"127.0.0.1",
		"::1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"fc00::1",
		"169.254.169.254",          // Cloud metadata endpoint
		"fe80::1",                  // IPv6 link-local
		"100.64.0.1",               // CGNAT
		"0.0.0.0",                  // Unspecified
		"0.1.2.3",                  // RFC 1122 "this network"
		"::",                       // IPv6 unspecified
		"::ffff:127.0.0.1",         // IPv4-mapped loopback
		"::ffff:169.254.169.254",   // IPv4-mapped metadata
		"64:ff9b::127.0.0.1",       // NAT64 loopback
		"64:ff9b::169.254.169.254", // NAT64 metadata
		"224.0.0.1",                // Multicast
		"255.255.255.255",          // Broadcast
	}

	for _, ipStr := range deniedIPs {
		req := &Request{
			Command:  CommandConnect,
			DestAddr: &AddrSpec{IP: net.ParseIP(ipStr), Port: 80},
		}
		if _, ok := rule.Allow(ctx, req); ok {
			t.Errorf("expected %s to be denied", ipStr)
		}
	}

	// Unresolved FQDN (IP == nil) must fail closed
	if _, ok := rule.Allow(ctx, &Request{
		Command:  CommandConnect,
		DestAddr: &AddrSpec{FQDN: "internal.local", Port: 80},
	}); ok {
		t.Error("expected unresolved FQDN to be denied by DenyPrivateIPs")
	}

	// Public IPs should be allowed
	allowedIPs := []string{
		"93.184.216.34",
		"1.1.1.1",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, ipStr := range allowedIPs {
		req := &Request{
			Command:  CommandConnect,
			DestAddr: &AddrSpec{IP: net.ParseIP(ipStr), Port: 443},
		}
		if _, ok := rule.Allow(ctx, req); !ok {
			t.Errorf("expected public IP %s to be allowed", ipStr)
		}
	}

	// UDP ASSOCIATE handshake with 0.0.0.0:0 should be allowed,
	// while a UDP datagram targeting a private IP must be denied.
	if _, ok := rule.Allow(ctx, &Request{
		Command:            CommandAssociate,
		DestAddr:           &AddrSpec{IP: net.IPv4zero, Port: 0},
		associateHandshake: true,
	}); !ok {
		t.Error("expected UDP ASSOCIATE handshake to be allowed")
	}
	if _, ok := rule.Allow(ctx, &Request{
		Command:  CommandAssociate,
		DestAddr: &AddrSpec{IP: net.ParseIP("169.254.169.254"), Port: 53},
	}); ok {
		t.Error("expected UDP datagram to private/metadata IP to be denied")
	}
}

func TestIsPrivateOrSpecialIP_IPv6Aliases(t *testing.T) {
	denied := []string{
		"2002:a9fe:a9fe::1",           // 6to4 embedding 169.254.169.254
		"2002:7f00:1::1",              // 6to4 embedding 127.0.0.1
		"2002:0a00:0001::1",           // 6to4 embedding 10.0.0.1
		"::a9fe:a9fe",                 // deprecated IPv4-compatible
		"fec0::1",                     // deprecated site-local
		"2001:0:a9fe:a9fe::ffff:ffff", // Teredo with server 169.254.169.254
		"2001:0:808:808::80ff:fffe",   // Teredo with client 127.0.0.1 (inverted)
	}
	for _, s := range denied {
		if !IsPrivateOrSpecialIP(net.ParseIP(s)) {
			t.Errorf("expected %s to be private/special", s)
		}
	}
	// 6to4 embedding a public IPv4 address (8.8.8.8) remains allowed.
	if IsPrivateOrSpecialIP(net.ParseIP("2002:0808:0808::1")) {
		t.Errorf("expected 6to4 of public IPv4 to be allowed")
	}
	// Teredo with public server (8.8.8.8) and public client (1.1.1.1) remains allowed.
	if IsPrivateOrSpecialIP(net.ParseIP("2001:0:808:808::fefe:fefe")) {
		t.Errorf("expected Teredo of public IPv4s to be allowed")
	}
}

func TestIsPrivateOrSpecialIP_SpecialRangesAndBoundaries(t *testing.T) {
	denied := []string{
		"192.0.2.1",              // TEST-NET-1
		"198.51.100.1",           // TEST-NET-2
		"203.0.113.1",            // TEST-NET-3
		"192.88.99.1",            // Deprecated 6to4 relay anycast
		"198.18.0.1",             // Benchmarking start
		"198.19.255.254",         // Benchmarking end
		"::ffff:0:127.0.0.1",     // RFC 2765 SIIT IPv4-translated
		"::ffff:0:169.254.169.254",
		"2001:10::1",             // ORCHID
		"2001:20::1",             // ORCHIDv2
		"3fff::1",                // RFC 9637 IPv6 documentation
		"5f00::1",                // RFC 9602 SRv6 SIDs
		"fd12:3456:789a::1",      // IPv6 ULA
		"ff02::1",                // IPv6 multicast
	}
	for _, s := range denied {
		if !IsPrivateOrSpecialIP(net.ParseIP(s)) {
			t.Errorf("expected %s to be denied as private/special", s)
		}
	}

	// Public boundary addresses adjacent to blocked ranges must remain allowed.
	allowed := []string{
		"1.0.0.1",
		"9.255.255.255",
		"11.0.0.1",
		"100.63.255.255",
		"100.128.0.1",
		"172.15.255.255",
		"172.32.0.1",
		"192.0.1.1",
		"192.0.3.1",
		"198.17.255.255",
		"198.20.0.1",
		"223.255.255.255",
		"2001:4860:4860::8888", // Google Public DNS IPv6
		"2606:4700:4700::1111", // Cloudflare IPv6
		"3ffe::1",
		"4000::1",
		"5eff::1",
		"5f01::1",
	}
	for _, s := range allowed {
		if IsPrivateOrSpecialIP(net.ParseIP(s)) {
			t.Errorf("expected public boundary IP %s to be allowed", s)
		}
	}
}

func TestRequestIsAssociateHandshake(t *testing.T) {
	var nilReq *Request
	if nilReq.IsAssociateHandshake() {
		t.Fatal("nil request must not be a handshake")
	}
	if (&Request{Command: CommandAssociate}).IsAssociateHandshake() {
		t.Fatal("per-datagram request must not be a handshake")
	}
	if !(&Request{Command: CommandAssociate, associateHandshake: true}).IsAssociateHandshake() {
		t.Fatal("expected handshake")
	}
}
