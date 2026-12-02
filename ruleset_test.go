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
