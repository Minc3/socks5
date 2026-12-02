package socks5

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"testing"
	"time"
)

type MockConn struct {
	buf bytes.Buffer
}

func (m *MockConn) Write(b []byte) (int, error) {
	return m.buf.Write(b)
}

func (m *MockConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: []byte{127, 0, 0, 1}, Port: 65432}
}

func (m *MockConn) Read(b []byte) (n int, err error)   { return 0, io.EOF }
func (m *MockConn) Close() error                       { return nil }
func (m *MockConn) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080} }
func (m *MockConn) SetDeadline(t time.Time) error      { return nil }
func (m *MockConn) SetReadDeadline(t time.Time) error  { return nil }
func (m *MockConn) SetWriteDeadline(t time.Time) error { return nil }

func TestRequest_Connect(t *testing.T) {
	// Create a local listener
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	defer l.Close()

	targetErrCh := make(chan error, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			targetErrCh <- err
			return
		}
		defer conn.Close()

		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			targetErrCh <- err
			return
		}

		if !bytes.Equal(buf, []byte("ping")) {
			targetErrCh <- errors.New("unexpected payload")
			return
		}
		_, err = conn.Write([]byte("pong"))
		targetErrCh <- err
	}()
	lAddr := l.Addr().(*net.TCPAddr)

	// Make server
	s := &Server{config: &Config{
		Rules:    PermitAll(),
		Resolver: DNSResolver{},
		Logger:   log.New(io.Discard, "", log.LstdFlags),
	}}

	// Create the connect request
	buf := bytes.NewBuffer(nil)
	buf.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1})

	port := []byte{0, 0}
	binary.BigEndian.PutUint16(port, uint16(lAddr.Port))
	buf.Write(port)

	// Send a ping
	buf.Write([]byte("ping"))

	// Handle the request
	resp := &MockConn{}
	req, err := NewRequest(buf)
	if err != nil {
		t.Fatalf("err: %v", err)
	}

	if err := s.handleRequest(req, resp); err != nil {
		t.Fatalf("err: %v", err)
	}

	// Verify response
	out := resp.buf.Bytes()
	expected := []byte{
		5,
		0,
		0,
		1,
		0, 0, 0, 0,
		0, 0,
		'p', 'o', 'n', 'g',
	}

	// Ignore the port for both
	out[8] = 0
	out[9] = 0

	if !bytes.Equal(out, expected) {
		t.Fatalf("bad: %v %v", out, expected)
	}

	if err := <-targetErrCh; err != nil {
		t.Fatalf("target err: %v", err)
	}
}

func TestRequest_Connect_RuleFail(t *testing.T) {
	// Create a local listener
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	defer l.Close()
	lAddr := l.Addr().(*net.TCPAddr)

	// Make server
	s := &Server{config: &Config{
		Rules:    PermitNone(),
		Resolver: DNSResolver{},
		Logger:   log.New(io.Discard, "", log.LstdFlags),
	}}

	// Create the connect request
	buf := bytes.NewBuffer(nil)
	buf.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1})

	port := []byte{0, 0}
	binary.BigEndian.PutUint16(port, uint16(lAddr.Port))
	buf.Write(port)

	// Send a ping
	buf.Write([]byte("ping"))

	// Handle the request
	resp := &MockConn{}
	req, err := NewRequest(buf)
	if err != nil {
		t.Fatalf("err: %v", err)
	}

	if err := s.handleRequest(req, resp); err == nil || !strings.Contains(err.Error(), "blocked by rules") {
		t.Fatalf("err: %v", err)
	}

	// Verify response
	out := resp.buf.Bytes()
	expected := []byte{
		5,
		2,
		0,
		1,
		0, 0, 0, 0,
		0, 0,
	}

	if !bytes.Equal(out, expected) {
		t.Fatalf("bad: %v %v", out, expected)
	}
}

func TestNewRequest_Validation(t *testing.T) {
	t.Run("non-zero RSV rejected", func(t *testing.T) {
		buf := bytes.NewBuffer([]byte{5, CommandConnect, 0x01, AddressIPv4, 127, 0, 0, 1, 0, 80})
		if _, err := NewRequest(buf); err == nil {
			t.Fatal("expected error for non-zero RSV byte")
		}
	})

	t.Run("empty domain name rejected", func(t *testing.T) {
		buf := bytes.NewBuffer([]byte{5, CommandConnect, 0x00, AddressDomainName, 0, 0, 80})
		if _, err := NewRequest(buf); err == nil {
			t.Fatal("expected error for empty domain name")
		}
	})

	t.Run("IPv6 parsed properly", func(t *testing.T) {
		ip6 := net.ParseIP("2001:db8::1").To16()
		buf := bytes.NewBuffer([]byte{5, CommandConnect, 0x00, AddressIPv6})
		buf.Write(ip6)
		buf.Write([]byte{0x01, 0xbb}) // 443
		req, err := NewRequest(buf)
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if !req.DestAddr.IP.Equal(ip6) || req.DestAddr.Port != 443 {
			t.Fatalf("unexpected dest: %+v", req.DestAddr)
		}
	})

	t.Run("unsupported version rejected", func(t *testing.T) {
		buf := bytes.NewBuffer([]byte{4, CommandConnect, 0x00, AddressIPv4, 127, 0, 0, 1, 0, 80})
		if _, err := NewRequest(buf); err == nil {
			t.Fatal("expected error for unsupported version")
		}
	})
}

func TestSendReply_Validation(t *testing.T) {
	var buf bytes.Buffer
	// Oversized FQDN (> 255 bytes) must fail instead of silently truncating length byte
	longFQDN := strings.Repeat("a", 256)
	if err := sendReply(&buf, ReplySucceeded, &AddrSpec{FQDN: longFQDN, Port: 80}); err == nil {
		t.Fatal("expected error for FQDN longer than 255 bytes")
	}

	// Out-of-range port
	if err := sendReply(&buf, ReplySucceeded, &AddrSpec{IP: net.IPv4(127, 0, 0, 1), Port: 70000}); err == nil {
		t.Fatal("expected error for port > 65535")
	}
	if err := sendReply(&buf, ReplySucceeded, &AddrSpec{IP: net.IPv4(127, 0, 0, 1), Port: -1}); err == nil {
		t.Fatal("expected error for negative port")
	}

	// IPv6 reply encoding
	buf.Reset()
	ip6 := net.ParseIP("2001:db8::1")
	if err := sendReply(&buf, ReplySucceeded, &AddrSpec{IP: ip6, Port: 443}); err != nil {
		t.Fatalf("err: %v", err)
	}
	out := buf.Bytes()
	if len(out) != 22 || out[3] != AddressIPv6 || binary.BigEndian.Uint16(out[20:22]) != 443 {
		t.Fatalf("unexpected IPv6 reply: %v", out)
	}
}

type nilRewriter struct{}

func (nilRewriter) Rewrite(ctx context.Context, req *Request) (context.Context, *AddrSpec) {
	return ctx, nil
}

func TestRequest_NilRewriterDoesNotPanic(t *testing.T) {
	s, _ := New(&Config{
		Rewriter: nilRewriter{},
		Rules:    PermitNone(),
		Logger:   log.New(io.Discard, "", 0),
	})

	req := &Request{
		Version:  socks5Version,
		Command:  CommandConnect,
		DestAddr: &AddrSpec{IP: net.IPv4(127, 0, 0, 1), Port: 80},
		bufConn:  bytes.NewBuffer(nil),
	}
	resp := &MockConn{}
	if err := s.handleRequest(req, resp); err == nil || !strings.Contains(err.Error(), "blocked by rules") {
		t.Fatalf("expected rule block error, got: %v", err)
	}
}

func TestRequest_LogSanitization(t *testing.T) {
	a := &AddrSpec{FQDN: "evil.com\r\nFAKE LOG ENTRY", Port: 80}
	s := a.String()
	if strings.ContainsAny(s, "\r\n") {
		t.Fatalf("AddrSpec.String() did not sanitize control characters: %q", s)
	}
}

func TestRequest_DialTimeout(t *testing.T) {
	s, _ := New(&Config{
		DialTimeout: 50 * time.Millisecond,
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
		Logger: log.New(io.Discard, "", 0),
	})

	req := &Request{
		Version:  socks5Version,
		Command:  CommandConnect,
		DestAddr: &AddrSpec{IP: net.IPv4(192, 0, 2, 1), Port: 80},
		bufConn:  bytes.NewBuffer(nil),
	}
	resp := &MockConn{}
	err := s.handleRequest(req, resp)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
	out := resp.buf.Bytes()
	if len(out) < 2 || out[1] != ReplyTTLExpired {
		t.Fatalf("expected ReplyTTLExpired (%d), got %v", ReplyTTLExpired, out)
	}
}

func TestRequest_UnsupportedCommandAndBind(t *testing.T) {
	s, _ := New(&Config{Logger: log.New(io.Discard, "", 0)})

	// Unsupported command
	resp := &MockConn{}
	req := &Request{
		Version:  socks5Version,
		Command:  0x99,
		DestAddr: &AddrSpec{IP: net.IPv4(127, 0, 0, 1), Port: 80},
	}
	if err := s.handleRequest(req, resp); err == nil {
		t.Fatal("expected error for unsupported command")
	}
	if out := resp.buf.Bytes(); len(out) < 2 || out[1] != ReplyCommandNotSupported {
		t.Fatalf("expected ReplyCommandNotSupported, got %v", out)
	}

	// BIND currently returns ReplyCommandNotSupported
	resp = &MockConn{}
	req = &Request{
		Version:  socks5Version,
		Command:  CommandBind,
		DestAddr: &AddrSpec{IP: net.IPv4(127, 0, 0, 1), Port: 80},
	}
	if err := s.handleRequest(req, resp); err != nil {
		t.Fatalf("unexpected error for bind: %v", err)
	}
	if out := resp.buf.Bytes(); len(out) < 2 || out[1] != ReplyCommandNotSupported {
		t.Fatalf("expected ReplyCommandNotSupported for bind, got %v", out)
	}
}

type failIfCalledResolver struct {
	called bool
}

func (f *failIfCalledResolver) Resolve(ctx context.Context, name string) (context.Context, net.IP, error) {
	f.called = true
	return ctx, nil, errors.New("resolver should not be called")
}

func TestRequest_UnsupportedCommandSkipsDNS(t *testing.T) {
	res := &failIfCalledResolver{}
	s, _ := New(&Config{
		Resolver: res,
		Logger:   log.New(io.Discard, "", 0),
	})

	resp := &MockConn{}
	req := &Request{
		Version:  socks5Version,
		Command:  0x99,
		DestAddr: &AddrSpec{FQDN: "oracle.example.com", Port: 80},
	}
	if err := s.handleRequest(req, resp); err == nil {
		t.Fatal("expected error for unsupported command")
	}
	if res.called {
		t.Fatal("SECURITY FAILURE: DNS resolver was called for an unsupported SOCKS5 command")
	}
}

func FuzzNewRequest(f *testing.F) {
	f.Add([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80})
	f.Add([]byte{5, 1, 0, 3, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0, 80})
	f.Add([]byte{5, 1, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 80})
	f.Add([]byte{5, 1, 0, 3, 0, 0, 80})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = NewRequest(bytes.NewReader(data))
	})
}
