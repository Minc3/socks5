package socks5

import (
	"context"
	"testing"
)

func TestDNSResolver(t *testing.T) {
	d := DNSResolver{}
	ctx := context.Background()

	_, addr, err := d.Resolve(ctx, "localhost")
	if err != nil {
		t.Fatalf("err: %v", err)
	}

	if !addr.IsLoopback() {
		t.Fatalf("expected loopback, got %v", addr)
	}
}

func TestDNSResolver_CancelledContext(t *testing.T) {
	d := DNSResolver{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, _, err := d.Resolve(ctx, "example.invalid")
	if err == nil {
		t.Fatal("expected error with cancelled context")
	}
}
