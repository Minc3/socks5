package socks5

import (
	"context"
	"fmt"
	"net"
)

// NameResolver is used to implement custom name resolution.
type NameResolver interface {
	Resolve(ctx context.Context, name string) (context.Context, net.IP, error)
}

// DNSResolver uses the system DNS to resolve host names.
type DNSResolver struct{}

// Resolve resolves a host name using the system default resolver while
// honoring context cancellation and deadlines.
func (d DNSResolver) Resolve(ctx context.Context, name string) (context.Context, net.IP, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, name)
	if err != nil {
		return ctx, nil, err
	}
	if len(addrs) == 0 {
		return ctx, nil, fmt.Errorf("no IP addresses found for %q", name)
	}
	// Match net.ResolveIPAddr("ip", name) behavior: prefer an IPv4 address
	// when available, falling back to the first address for IPv6-only hosts.
	for _, addr := range addrs {
		if ip4 := addr.IP.To4(); ip4 != nil {
			return ctx, ip4, nil
		}
	}
	return ctx, addrs[0].IP, nil
}
