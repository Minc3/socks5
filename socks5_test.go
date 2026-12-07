package socks5

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"testing"
	"time"
)

func TestSOCKS5_Connect(t *testing.T) {
	// Create a local echo target listener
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

	// Create a socks server
	creds := StaticCredentials{
		"foo": "bar",
	}
	cator := UserPassAuthenticator{Credentials: creds}
	conf := &Config{
		AuthMethods: []Authenticator{cator},
		Logger:      log.New(io.Discard, "", log.LstdFlags),
	}
	serv, err := New(conf)
	if err != nil {
		t.Fatalf("err: %v", err)
	}

	// Start listening on an ephemeral port
	socksListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	defer socksListener.Close()

	go func() {
		_ = serv.Serve(socksListener)
	}()

	// Connect to SOCKS5 server
	conn, err := net.Dial("tcp", socksListener.Addr().String())
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	defer conn.Close()

	// Connect, auth and connect to local target
	req := bytes.NewBuffer(nil)
	req.Write([]byte{5})
	req.Write([]byte{2, AuthMethodNoAuth, AuthMethodUserPass})
	req.Write([]byte{1, 3, 'f', 'o', 'o', 3, 'b', 'a', 'r'})
	req.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1})

	port := []byte{0, 0}
	binary.BigEndian.PutUint16(port, uint16(lAddr.Port))
	req.Write(port)

	// Send a ping
	req.Write([]byte("ping"))

	// Send all the bytes
	if _, err := conn.Write(req.Bytes()); err != nil {
		t.Fatalf("write err: %v", err)
	}

	// Verify response
	expected := []byte{
		socks5Version, AuthMethodUserPass,
		1, AuthUserPassStatusSuccess,
		5,
		0,
		0,
		1,
		0, 0, 0, 0,
		0, 0,
		'p', 'o', 'n', 'g',
	}
	out := make([]byte, len(expected))

	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("deadline err: %v", err)
	}
	if _, err := io.ReadFull(conn, out); err != nil {
		t.Fatalf("err: %v", err)
	}

	// Ignore the port
	out[12] = 0
	out[13] = 0

	if !bytes.Equal(out, expected) {
		t.Fatalf("bad: %v", out)
	}

	if err := <-targetErrCh; err != nil {
		t.Fatalf("target err: %v", err)
	}
}

func TestSOCKS5_Connect_DomainName(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	defer l.Close()

	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 2)
		if _, err := io.ReadFull(conn, buf); err == nil {
			_, _ = conn.Write([]byte("ok"))
		}
	}()
	lAddr := l.Addr().(*net.TCPAddr)

	serv, err := New(&Config{Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatalf("err: %v", err)
	}

	socksListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	defer socksListener.Close()
	go func() { _ = serv.Serve(socksListener) }()

	conn, err := net.Dial("tcp", socksListener.Addr().String())
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	defer conn.Close()

	host := "localhost"
	req := bytes.NewBuffer(nil)
	req.Write([]byte{5, 1, AuthMethodNoAuth})
	req.Write([]byte{5, CommandConnect, 0, AddressDomainName, byte(len(host))})
	req.WriteString(host)
	port := make([]byte, 2)
	binary.BigEndian.PutUint16(port, uint16(lAddr.Port))
	req.Write(port)
	req.WriteString("hi")

	if _, err := conn.Write(req.Bytes()); err != nil {
		t.Fatalf("write err: %v", err)
	}

	// Auth reply (2) + Connect reply (10) + "ok" (2)
	out := make([]byte, 14)
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn, out); err != nil {
		t.Fatalf("read err: %v", err)
	}
	if out[1] != AuthMethodNoAuth || out[3] != ReplySucceeded {
		t.Fatalf("unexpected reply: %v", out)
	}
	if string(out[12:]) != "ok" {
		t.Fatalf("unexpected payload: %q", string(out[12:]))
	}
}

func TestSOCKS5_HandshakeTimeout(t *testing.T) {
	serv, err := New(&Config{
		HandshakeTimeout: 80 * time.Millisecond,
		Logger:           log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("err: %v", err)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	done := make(chan error, 1)
	go func() {
		done <- serv.ServeConn(c1)
	}()

	// Send only the version byte and stall (slowloris)
	if _, err := c2.Write([]byte{socks5Version}); err != nil {
		t.Fatalf("write err: %v", err)
	}

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected handshake timeout error, got nil")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeConn did not enforce HandshakeTimeout")
	}
}

func TestSOCKS5_InvalidVersionAndAddrType(t *testing.T) {
	serv, err := New(&Config{Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatalf("err: %v", err)
	}

	t.Run("invalid version", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		done := make(chan error, 1)
		go func() { done <- serv.ServeConn(c1) }()

		_, _ = c2.Write([]byte{4})
		if err := <-done; err == nil {
			t.Fatal("expected error for SOCKS4 version")
		}
	})

	t.Run("unrecognized addr type", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		done := make(chan error, 1)
		go func() { done <- serv.ServeConn(c1) }()

		// Valid auth + request with invalid ATYP 0x09
		_, _ = c2.Write([]byte{5, 1, AuthMethodNoAuth, 5, CommandConnect, 0, 0x09})

		// Expect auth reply (2) + addr type not supported reply (10)
		reply := make([]byte, 12)
		_ = c2.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := io.ReadFull(c2, reply); err != nil {
			t.Fatalf("read reply err: %v", err)
		}
		if reply[3] != ReplyAddrTypeNotSupported {
			t.Fatalf("expected ReplyAddrTypeNotSupported (%d), got %d", ReplyAddrTypeNotSupported, reply[3])
		}
		if err := <-done; err == nil {
			t.Fatal("expected error for unrecognized addr type")
		}
	})
}

func TestNew_ConfigValidationAndIsolation(t *testing.T) {
	// Nil config should succeed with safe defaults
	s, err := New(nil)
	if err != nil {
		t.Fatalf("New(nil) failed: %v", err)
	}
	if s.config.Rules == nil || s.config.Resolver == nil || s.config.Logger == nil {
		t.Fatal("expected defaults to be initialized")
	}

	// Invalid BindPort
	if _, err := New(&Config{BindPort: -1}); err == nil {
		t.Fatal("expected error for negative BindPort")
	}
	if _, err := New(&Config{BindPort: 70000}); err == nil {
		t.Fatal("expected error for out-of-range BindPort")
	}

	// Nil Authenticator in AuthMethods
	if _, err := New(&Config{AuthMethods: []Authenticator{nil}}); err == nil {
		t.Fatal("expected error for nil Authenticator")
	}

	// Caller Config mutation must not mutate Server config
	origIP := net.IPv4(127, 0, 0, 1).To4()
	origConf := &Config{
		BindIP: origIP,
	}
	s, err = New(origConf)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	origIP[3] = 99
	origConf.Rules = PermitNone()
	if s.config.BindIP.Equal(net.IPv4(127, 0, 0, 99)) {
		t.Fatal("mutating caller BindIP mutated server BindIP")
	}
	if origConf.Logger != nil {
		t.Fatal("New should not mutate caller Config struct")
	}

	// Credentials combined with existing AuthMethods should append UserPassAuthenticator
	s, err = New(&Config{
		AuthMethods: []Authenticator{&NoAuthAuthenticator{}},
		Credentials: StaticCredentials{"u": "p"},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	if _, ok := s.authMethods[AuthMethodUserPass]; !ok {
		t.Fatal("expected UserPassAuthenticator to be registered when Credentials is set")
	}

	// Invalid BindIP length
	if _, err := New(&Config{BindIP: net.IP{1, 2, 3}}); err == nil {
		t.Fatal("expected error for malformed BindIP")
	}

	// Invalid Authenticator claiming AuthMethodNoAcceptable (0xFF)
	if _, err := New(&Config{AuthMethods: []Authenticator{badAuthCode{}}}); err == nil {
		t.Fatal("expected error for Authenticator with code 0xFF")
	}
}

type badAuthCode struct{}

func (badAuthCode) Authenticate(r io.Reader, w io.Writer) (*AuthContext, error) { return nil, nil }
func (badAuthCode) GetCode() uint8                                              { return AuthMethodNoAcceptable }

func TestServer_LogSanitization(t *testing.T) {
	var logBuf bytes.Buffer
	s, err := New(&Config{
		Logger: log.New(&logBuf, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	s.logf("socks: failed to resolve %v", errors.New("lookup evil\r\nFAKE LINE\x1b[31m: no such host"))
	out := logBuf.String()
	// log.Logger appends one trailing newline; there must be no embedded CR, LF, or ESC.
	trimmed := bytes.TrimSuffix([]byte(out), []byte("\n"))
	if bytes.ContainsAny(trimmed, "\r\n\x1b") {
		t.Fatalf("SECURITY FAILURE: unsanitized control characters in log output: %q", out)
	}
}

func TestSOCKS5_SendReplyWriteDeadline(t *testing.T) {
	serv, err := New(&Config{
		HandshakeTimeout: 80 * time.Millisecond,
		Rules:            PermitNone(),
		Logger:           log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	done := make(chan error, 1)
	go func() {
		done <- serv.ServeConn(c1)
	}()

	// Complete auth and read the 2-byte auth reply so ServeConn proceeds to handleRequest.
	if _, err := c2.Write([]byte{socks5Version, 1, AuthMethodNoAuth}); err != nil {
		t.Fatalf("write auth: %v", err)
	}
	authReply := make([]byte, 2)
	if _, err := io.ReadFull(c2, authReply); err != nil {
		t.Fatalf("read auth reply: %v", err)
	}

	// Send CONNECT request, then deliberately stop reading so sendReply blocks on net.Pipe.
	if _, err := c2.Write([]byte{socks5Version, CommandConnect, 0, AddressIPv4, 127, 0, 0, 1, 0, 80}); err != nil {
		t.Fatalf("write connect: %v", err)
	}

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected write timeout error when client stalls reading reply")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeConn hung indefinitely in sendReply without write deadline")
	}
}
