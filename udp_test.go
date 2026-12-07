package socks5

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"
)

func startUDPEchoServer(t *testing.T) (*net.UDPConn, *net.UDPAddr) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(buf[:n], addr)
		}
	}()

	return conn, conn.LocalAddr().(*net.UDPAddr)
}

func makeSOCKS5UDPPacket(target *net.UDPAddr, payload []byte) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x00, 0x00, 0x00}) // RSV=0, FRAG=0
	if ip4 := target.IP.To4(); ip4 != nil {
		buf.WriteByte(AddressIPv4)
		buf.Write(ip4)
	} else {
		buf.WriteByte(AddressIPv6)
		buf.Write(target.IP.To16())
	}
	port := make([]byte, 2)
	binary.BigEndian.PutUint16(port, uint16(target.Port))
	buf.Write(port)
	buf.Write(payload)
	return buf.Bytes()
}

func doUDPAssociate(t *testing.T, socksAddr string, user, pass string, clientPort uint16) (net.Conn, *net.UDPAddr) {
	t.Helper()
	tcpConn, err := net.Dial("tcp", socksAddr)
	if err != nil {
		t.Fatalf("dial socks tcp: %v", err)
	}
	_ = tcpConn.SetDeadline(time.Now().Add(2 * time.Second))

	if user != "" {
		// Negotiate user/pass auth
		if _, err := tcpConn.Write([]byte{socks5Version, 1, AuthMethodUserPass}); err != nil {
			t.Fatalf("write auth methods: %v", err)
		}
		reply := make([]byte, 2)
		if _, err := io.ReadFull(tcpConn, reply); err != nil {
			t.Fatalf("read auth method reply: %v", err)
		}
		if reply[1] != AuthMethodUserPass {
			t.Fatalf("expected userpass auth, got %v", reply)
		}
		var authBuf bytes.Buffer
		authBuf.WriteByte(AuthUserPassVersion)
		authBuf.WriteByte(byte(len(user)))
		authBuf.WriteString(user)
		authBuf.WriteByte(byte(len(pass)))
		authBuf.WriteString(pass)
		if _, err := tcpConn.Write(authBuf.Bytes()); err != nil {
			t.Fatalf("write credentials: %v", err)
		}
		if _, err := io.ReadFull(tcpConn, reply); err != nil {
			t.Fatalf("read credentials reply: %v", err)
		}
		if reply[1] != AuthUserPassStatusSuccess {
			t.Fatalf("auth failed: %v", reply)
		}
	} else {
		if _, err := tcpConn.Write([]byte{socks5Version, 1, AuthMethodNoAuth}); err != nil {
			t.Fatalf("write no-auth: %v", err)
		}
		reply := make([]byte, 2)
		if _, err := io.ReadFull(tcpConn, reply); err != nil {
			t.Fatalf("read no-auth reply: %v", err)
		}
		if reply[1] != AuthMethodNoAuth {
			t.Fatalf("expected no-auth, got %v", reply)
		}
	}

	// Send UDP ASSOCIATE request (0.0.0.0:clientPort)
	req := make([]byte, 10)
	req[0] = socks5Version
	req[1] = CommandAssociate
	req[2] = 0x00
	req[3] = AddressIPv4
	binary.BigEndian.PutUint16(req[8:10], clientPort)
	if _, err := tcpConn.Write(req); err != nil {
		t.Fatalf("write udp associate: %v", err)
	}

	// Read reply header
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(tcpConn, hdr); err != nil {
		t.Fatalf("read associate reply header: %v", err)
	}
	if hdr[0] != socks5Version || hdr[1] != ReplySucceeded {
		t.Fatalf("associate failed: %v", hdr)
	}

	var ip net.IP
	switch hdr[3] {
	case AddressIPv4:
		ip = make([]byte, 4)
		if _, err := io.ReadFull(tcpConn, ip); err != nil {
			t.Fatalf("read ipv4: %v", err)
		}
	case AddressIPv6:
		ip = make([]byte, 16)
		if _, err := io.ReadFull(tcpConn, ip); err != nil {
			t.Fatalf("read ipv6: %v", err)
		}
	default:
		t.Fatalf("unexpected reply atyp: %d", hdr[3])
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(tcpConn, portBuf); err != nil {
		t.Fatalf("read port: %v", err)
	}
	_ = tcpConn.SetDeadline(time.Time{})

	return tcpConn, &net.UDPAddr{
		IP:   ip,
		Port: int(binary.BigEndian.Uint16(portBuf)),
	}
}

func TestUDPAssociate_EphemeralPort(t *testing.T) {
	_, echoAddr := startUDPEchoServer(t)

	serv, err := New(&Config{
		Credentials: StaticCredentials{"alice": "secret"},
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	go func() { _ = serv.Serve(l) }()

	// Establish authenticated UDP association
	tcpConn, relayAddr := doUDPAssociate(t, l.Addr().String(), "alice", "secret", 0)
	defer tcpConn.Close()

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	defer clientUDP.Close()

	// 1) Relay IPv4 datagram
	pkt := makeSOCKS5UDPPacket(echoAddr, []byte("hello udp"))
	if _, err := clientUDP.WriteToUDP(pkt, relayAddr); err != nil {
		t.Fatalf("write udp: %v", err)
	}

	resp := make([]byte, 1024)
	_ = clientUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := clientUDP.ReadFromUDP(resp)
	if err != nil {
		t.Fatalf("read udp resp: %v", err)
	}
	target, payload, err := parseUDPPacket(resp[:n])
	if err != nil {
		t.Fatalf("parse resp: %v", err)
	}
	if !target.IP.Equal(echoAddr.IP) || target.Port != echoAddr.Port {
		t.Fatalf("unexpected source addr: %+v, want %v", target, echoAddr)
	}
	if string(payload) != "hello udp" {
		t.Fatalf("unexpected payload: %q", string(payload))
	}

	// 2) Relay FQDN datagram ("localhost")
	var fqdnBuf bytes.Buffer
	fqdnBuf.Write([]byte{0x00, 0x00, 0x00, AddressDomainName, 9})
	fqdnBuf.WriteString("localhost")
	portBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(portBuf, uint16(echoAddr.Port))
	fqdnBuf.Write(portBuf)
	fqdnBuf.WriteString("hello fqdn")

	if _, err := clientUDP.WriteToUDP(fqdnBuf.Bytes(), relayAddr); err != nil {
		t.Fatalf("write fqdn udp: %v", err)
	}
	_ = clientUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = clientUDP.ReadFromUDP(resp)
	if err != nil {
		t.Fatalf("read fqdn udp resp: %v", err)
	}
	_, payload, err = parseUDPPacket(resp[:n])
	if err != nil {
		t.Fatalf("parse fqdn resp: %v", err)
	}
	if string(payload) != "hello fqdn" {
		t.Fatalf("unexpected fqdn payload: %q", string(payload))
	}

	// 3) Another local port must NOT be able to hijack this bound session
	otherClient, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen other udp: %v", err)
	}
	defer otherClient.Close()
	if _, err := otherClient.WriteToUDP(makeSOCKS5UDPPacket(echoAddr, []byte("hijack")), relayAddr); err != nil {
		t.Fatalf("write hijack udp: %v", err)
	}
	_ = otherClient.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, _, err := otherClient.ReadFromUDP(resp); err == nil {
		t.Fatalf("expected hijacker UDP packet to be dropped, but received %d bytes", n)
	}

	// 4) Closing TCP control connection must immediately terminate the UDP relay
	_ = tcpConn.Close()
	time.Sleep(50 * time.Millisecond)

	if _, err := clientUDP.WriteToUDP(makeSOCKS5UDPPacket(echoAddr, []byte("after close")), relayAddr); err != nil {
		t.Fatalf("write after close: %v", err)
	}
	_ = clientUDP.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, _, err := clientUDP.ReadFromUDP(resp); err == nil {
		t.Fatalf("expected UDP relay to be closed after TCP close, got %d bytes", n)
	}
}

func TestUDPAssociate_FixedBindPort_BlocksUnauthenticated(t *testing.T) {
	_, echoAddr := startUDPEchoServer(t)

	// Pick a free UDP port for fixed BindPort testing
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("probe udp port: %v", err)
	}
	fixedPort := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()

	serv, err := New(&Config{
		Credentials: StaticCredentials{"bob": "pass123"},
		BindIP:      net.IPv4(127, 0, 0, 1),
		BindPort:    fixedPort,
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- serv.Serve(l) }()
	defer func() {
		_ = l.Close()
		<-serveDone
	}()

	// Wait briefly for Serve to bind shared UDP port
	relayAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: fixedPort}
	time.Sleep(30 * time.Millisecond)

	// 1) Unauthenticated client sends UDP packet directly to BindPort -> MUST be dropped!
	unauthUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen unauth udp: %v", err)
	}
	defer unauthUDP.Close()

	if _, err := unauthUDP.WriteToUDP(makeSOCKS5UDPPacket(echoAddr, []byte("unauth")), relayAddr); err != nil {
		t.Fatalf("write unauth udp: %v", err)
	}
	resp := make([]byte, 1024)
	_ = unauthUDP.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, _, err := unauthUDP.ReadFromUDP(resp); err == nil {
		t.Fatalf("SECURITY FAILURE: unauthenticated UDP packet was relayed (%d bytes)", n)
	}

	// 2) Authenticated client performs UDP ASSOCIATE specifying its UDP port
	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	defer clientUDP.Close()
	clientPort := uint16(clientUDP.LocalAddr().(*net.UDPAddr).Port)

	tcpConn, assignedRelay := doUDPAssociate(t, l.Addr().String(), "bob", "pass123", clientPort)
	if assignedRelay.Port != fixedPort {
		t.Fatalf("expected fixed BindPort %d, got %d", fixedPort, assignedRelay.Port)
	}

	if _, err := clientUDP.WriteToUDP(makeSOCKS5UDPPacket(echoAddr, []byte("auth ok")), assignedRelay); err != nil {
		t.Fatalf("write auth udp: %v", err)
	}
	_ = clientUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := clientUDP.ReadFromUDP(resp)
	if err != nil {
		t.Fatalf("read auth udp resp: %v", err)
	}
	_, payload, err := parseUDPPacket(resp[:n])
	if err != nil {
		t.Fatalf("parse resp: %v", err)
	}
	if string(payload) != "auth ok" {
		t.Fatalf("unexpected payload: %q", string(payload))
	}

	// 3) Unauthenticated port on same IP must still be blocked
	if _, err := unauthUDP.WriteToUDP(makeSOCKS5UDPPacket(echoAddr, []byte("still unauth")), assignedRelay); err != nil {
		t.Fatalf("write unauth udp: %v", err)
	}
	_ = unauthUDP.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, _, err := unauthUDP.ReadFromUDP(resp); err == nil {
		t.Fatalf("SECURITY FAILURE: unauthenticated sibling port was relayed (%d bytes)", n)
	}

	// 4) Close TCP control conn -> authenticated client's UDP must now be dropped
	_ = tcpConn.Close()
	time.Sleep(50 * time.Millisecond)

	if _, err := clientUDP.WriteToUDP(makeSOCKS5UDPPacket(echoAddr, []byte("post-close")), assignedRelay); err != nil {
		t.Fatalf("write post-close udp: %v", err)
	}
	_ = clientUDP.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, _, err := clientUDP.ReadFromUDP(resp); err == nil {
		t.Fatalf("expected UDP packet after TCP close to be dropped, got %d bytes", n)
	}
}

func TestUDPAssociate_DenyPrivateIPsBlocksTarget(t *testing.T) {
	_, echoAddr := startUDPEchoServer(t)

	serv, err := New(&Config{
		Rules:  DenyPrivateIPs(PermitAll()),
		Logger: log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	go func() { _ = serv.Serve(l) }()

	// Handshake with 0.0.0.0:0 succeeds, then datagram to 127.0.0.1 is blocked by DenyPrivateIPs
	tcpConn, relayAddr := doUDPAssociate(t, l.Addr().String(), "", "", 0)
	defer tcpConn.Close()

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	defer clientUDP.Close()

	if _, err := clientUDP.WriteToUDP(makeSOCKS5UDPPacket(echoAddr, []byte("ssrf")), relayAddr); err != nil {
		t.Fatalf("write udp: %v", err)
	}

	resp := make([]byte, 1024)
	_ = clientUDP.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, _, err := clientUDP.ReadFromUDP(resp); err == nil {
		t.Fatalf("SECURITY FAILURE: UDP packet to loopback bypassed DenyPrivateIPs (%d bytes)", n)
	}
}

func TestUDPAssociate_ConcurrentSessionsNoRace(t *testing.T) {
	_, echoAddr := startUDPEchoServer(t)

	serv, err := New(&Config{
		Logger: log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	go func() { _ = serv.Serve(l) }()

	const workers = 6
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tcpConn, relayAddr := doUDPAssociate(t, l.Addr().String(), "", "", 0)
			defer tcpConn.Close()

			c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			if err != nil {
				errCh <- err
				return
			}
			defer c.Close()

			if _, err := c.WriteToUDP(makeSOCKS5UDPPacket(echoAddr, []byte("race")), relayAddr); err != nil {
				errCh <- err
				return
			}
			buf := make([]byte, 512)
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _, err := c.ReadFromUDP(buf)
			if err != nil {
				errCh <- err
				return
			}
			_, payload, err := parseUDPPacket(buf[:n])
			if err != nil {
				errCh <- err
				return
			}
			if string(payload) != "race" {
				errCh <- errors.New("payload mismatch")
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent UDP worker failed: %v", err)
	}
}

func TestParseUDPPacket_Validation(t *testing.T) {
	t.Run("non-zero RSV rejected", func(t *testing.T) {
		pkt := []byte{0x00, 0x01, 0x00, AddressIPv4, 127, 0, 0, 1, 0, 53, 'a'}
		if _, _, err := parseUDPPacket(pkt); err == nil {
			t.Fatal("expected error for non-zero RSV")
		}
	})

	t.Run("non-zero FRAG rejected with ErrUDPFragmentNoSupported", func(t *testing.T) {
		pkt := []byte{0x00, 0x00, 0x01, AddressIPv4, 127, 0, 0, 1, 0, 53, 'a'}
		_, _, err := parseUDPPacket(pkt)
		if !errors.Is(err, ErrUDPFragmentNoSupported) {
			t.Fatalf("expected ErrUDPFragmentNoSupported, got %v", err)
		}
		if ErrUDPFragmentNoSupported.Error() == "" {
			t.Fatal("ErrUDPFragmentNoSupported should have a non-empty message")
		}
	})

	t.Run("short domain name allowed", func(t *testing.T) {
		// Domain "a" (1 byte): RSV(2)+FRAG(1)+ATYP(1)+LEN(1)+NAME(1)+PORT(2) = 8 bytes
		pkt := []byte{0x00, 0x00, 0x00, AddressDomainName, 1, 'a', 0, 53, 'x'}
		dest, payload, err := parseUDPPacket(pkt)
		if err != nil {
			t.Fatalf("unexpected error for short domain: %v", err)
		}
		if dest.FQDN != "a" || dest.Port != 53 || string(payload) != "x" {
			t.Fatalf("unexpected result: dest=%+v payload=%q", dest, payload)
		}
	})

	t.Run("empty domain rejected", func(t *testing.T) {
		pkt := []byte{0x00, 0x00, 0x00, AddressDomainName, 0, 0, 53}
		if _, _, err := parseUDPPacket(pkt); err == nil {
			t.Fatal("expected error for empty domain")
		}
	})

	t.Run("port 0 rejected", func(t *testing.T) {
		pkt := []byte{0x00, 0x00, 0x00, AddressIPv4, 127, 0, 0, 1, 0, 0}
		if _, _, err := parseUDPPacket(pkt); err == nil {
			t.Fatal("expected error for port 0")
		}
	})

	t.Run("IPv6 parsed properly", func(t *testing.T) {
		ip6 := net.ParseIP("2001:db8::1").To16()
		pkt := append([]byte{0x00, 0x00, 0x00, AddressIPv6}, ip6...)
		pkt = append(pkt, 0x00, 0x35, 'o', 'k')
		dest, payload, err := parseUDPPacket(pkt)
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if !dest.IP.Equal(ip6) || dest.Port != 53 || string(payload) != "ok" {
			t.Fatalf("unexpected ipv6 result: dest=%+v payload=%q", dest, payload)
		}
	})
}

func TestBuildUDPHeader(t *testing.T) {
	buf := make([]byte, maxUDPHeaderSize+4)
	copy(buf[maxUDPHeaderSize:], "ping")

	// IPv4
	start, err := buildUDPHeader(buf[:maxUDPHeaderSize], netip.MustParseAddrPort("127.0.0.1:5353"))
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	dest, payload, err := parseUDPPacket(buf[start:])
	if err != nil {
		t.Fatalf("parse built ipv4: %v", err)
	}
	if !dest.IP.Equal(net.IPv4(127, 0, 0, 1)) || dest.Port != 5353 || string(payload) != "ping" {
		t.Fatalf("unexpected ipv4 roundtrip: %+v %q", dest, payload)
	}

	// IPv6
	start, err = buildUDPHeader(buf[:maxUDPHeaderSize], netip.MustParseAddrPort("[2001:db8::1]:443"))
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	dest, payload, err = parseUDPPacket(buf[start:])
	if err != nil {
		t.Fatalf("parse built ipv6: %v", err)
	}
	if !dest.IP.Equal(net.ParseIP("2001:db8::1")) || dest.Port != 443 || string(payload) != "ping" {
		t.Fatalf("unexpected ipv6 roundtrip: %+v %q", dest, payload)
	}
}

func TestUDPAssociate_UnsolicitedInboundDropped(t *testing.T) {
	serv, err := New(&Config{
		Logger: log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Create a client UDP socket to receive replies
	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	defer clientUDP.Close()
	clientAddr := clientUDP.LocalAddr().(*net.UDPAddr).AddrPort()

	received := make(chan []byte, 4)
	session := newUDPSession(
		serv,
		t.Context(),
		&Request{RemoteAddr: &AddrSpec{IP: net.IPv4(127, 0, 0, 1), Port: 12345}},
		netip.MustParseAddr("127.0.0.1"),
		clientAddr.Port(),
		func(data []byte, dst netip.AddrPort) error {
			cp := append([]byte(nil), data...)
			received <- cp
			return nil
		},
	)
	defer session.Close()

	// Send one legitimate packet to an echo server so outbound4 is initialized and clientAddr is bound
	_, echoAddr := startUDPEchoServer(t)
	session.handleClientPacket(makeSOCKS5UDPPacket(echoAddr, []byte("legit")), clientAddr)

	select {
	case pkt := <-received:
		_, payload, err := parseUDPPacket(pkt)
		if err != nil || string(payload) != "legit" {
			t.Fatalf("unexpected legit reply: %q err=%v", payload, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for legit echo")
	}

	// Now send an unsolicited UDP datagram from an unknown third-party socket directly to outbound4
	session.mu.Lock()
	outboundAddr := session.outbound4.LocalAddr().(*net.UDPAddr)
	session.mu.Unlock()

	attacker, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen attacker: %v", err)
	}
	defer attacker.Close()

	if _, err := attacker.WriteToUDP([]byte("spoofed"), outboundAddr); err != nil {
		t.Fatalf("write attacker: %v", err)
	}

	select {
	case pkt := <-received:
		t.Fatalf("SECURITY FAILURE: unsolicited inbound UDP packet was forwarded (%d bytes)", len(pkt))
	case <-time.After(150 * time.Millisecond):
		// Expected: dropped
	}
}

type blockingResolver struct {
	started chan struct{}
}

func (b *blockingResolver) Resolve(ctx context.Context, name string) (context.Context, net.IP, error) {
	select {
	case b.started <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return ctx, nil, ctx.Err()
}

func TestUDPAssociate_CancelDuringSlowDNS(t *testing.T) {
	res := &blockingResolver{started: make(chan struct{}, 1)}
	serv, err := New(&Config{
		Resolver:    res,
		DialTimeout: 30 * time.Second,
		Logger:      log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()

	connDone := make(chan error, 1)
	go func() {
		conn, acceptErr := l.Accept()
		if acceptErr != nil {
			connDone <- acceptErr
			return
		}
		connDone <- serv.ServeConn(conn)
	}()

	tcpConn, relayAddr := doUDPAssociate(t, l.Addr().String(), "", "", 0)

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	defer clientUDP.Close()

	// Send UDP packet with FQDN to trigger blockingResolver
	var pkt bytes.Buffer
	pkt.Write([]byte{0, 0, 0, AddressDomainName, 8})
	pkt.WriteString("slow.tld")
	pkt.Write([]byte{0, 53})
	pkt.WriteString("q")
	if _, err := clientUDP.WriteToUDP(pkt.Bytes(), relayAddr); err != nil {
		t.Fatalf("write udp: %v", err)
	}

	// Wait until resolver is actively blocked
	select {
	case <-res.started:
	case <-time.After(2 * time.Second):
		t.Fatal("resolver was not invoked")
	}

	// Closing TCP control conn must immediately cancel resolver and return ServeConn
	_ = tcpConn.Close()
	select {
	case <-connDone:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeConn did not promptly tear down UDP association during slow DNS")
	}
}

func FuzzParseUDPPacket(f *testing.F) {
	f.Add([]byte{0, 0, 0, AddressIPv4, 127, 0, 0, 1, 0, 53, 'a', 'b'})
	f.Add([]byte{0, 0, 0, AddressDomainName, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0, 53})
	f.Add([]byte{0, 0, 1, AddressIPv4, 127, 0, 0, 1, 0, 53})
	f.Add([]byte{0, 0, 0, AddressIPv6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 53})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = parseUDPPacket(data)
	})
}

type fqdnRewriter struct{ to *AddrSpec }

func (r fqdnRewriter) Rewrite(ctx context.Context, _ *Request) (context.Context, *AddrSpec) {
	return ctx, r.to
}

type recordingResolver struct {
	mu    sync.Mutex
	names []string
	ip    net.IP
}

func (r *recordingResolver) Resolve(ctx context.Context, name string) (context.Context, net.IP, error) {
	r.mu.Lock()
	r.names = append(r.names, name)
	r.mu.Unlock()
	return ctx, r.ip, nil
}

type recordingRules struct {
	mu   sync.Mutex
	seen []*AddrSpec
}

func (r *recordingRules) Allow(ctx context.Context, req *Request) (context.Context, bool) {
	if !req.IsAssociateHandshake() {
		r.mu.Lock()
		d := *req.RealDestAddr()
		r.seen = append(r.seen, &d)
		r.mu.Unlock()
	}
	return ctx, true
}

// A rewriter returning an FQDN-only destination must be resolved with the
// configured Resolver, and RuleSets must see the resolved IP.
func TestUDPAssociate_RewrittenFQDNUsesConfiguredResolver(t *testing.T) {
	_, echoAddr := startUDPEchoServer(t)
	res := &recordingResolver{ip: net.IPv4(127, 0, 0, 1)}
	rules := &recordingRules{}
	serv, err := New(&Config{
		Resolver: res,
		Rules:    rules,
		Rewriter: fqdnRewriter{to: &AddrSpec{FQDN: "echo.internal", Port: echoAddr.Port}},
		Logger:   log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	go func() { _ = serv.Serve(l) }()

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	defer clientUDP.Close()

	tcpConn, relayAddr := doUDPAssociate(t, l.Addr().String(), "", "", 0)
	defer tcpConn.Close()

	// Original target is irrelevant; the rewriter redirects to echo.internal.
	orig := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 9}
	if _, err := clientUDP.WriteToUDP(makeSOCKS5UDPPacket(orig, []byte("hi")), relayAddr); err != nil {
		t.Fatalf("write udp: %v", err)
	}
	resp := make([]byte, 1024)
	_ = clientUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := clientUDP.ReadFromUDP(resp)
	if err != nil {
		t.Fatalf("read udp resp: %v", err)
	}
	if _, payload, err := parseUDPPacket(resp[:n]); err != nil || string(payload) != "hi" {
		t.Fatalf("unexpected response payload %q err=%v", payload, err)
	}

	res.mu.Lock()
	names := append([]string(nil), res.names...)
	res.mu.Unlock()
	if len(names) != 1 || names[0] != "echo.internal" {
		t.Fatalf("configured resolver not used for rewritten FQDN: %v", names)
	}
	rules.mu.Lock()
	defer rules.mu.Unlock()
	if len(rules.seen) != 1 || !rules.seen[0].IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("rules did not see resolved IP: %+v", rules.seen)
	}
}

// With a fixed BindPort and ServeConn driven directly (no Serve), concurrent
// associations must share one lazily started relay, which is released when the
// last association ends.
func TestUDPAssociate_FixedBindPort_DirectServeConn(t *testing.T) {
	_, echoAddr := startUDPEchoServer(t)

	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("probe udp port: %v", err)
	}
	fixedPort := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()

	serv, err := New(&Config{
		BindPort: fixedPort,
		Logger:   log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()

	var serveWG sync.WaitGroup
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			serveWG.Add(1)
			go func() {
				defer serveWG.Done()
				_ = serv.ServeConn(conn)
			}()
		}
	}()

	var tcpConns []net.Conn
	for i := 0; i < 2; i++ {
		clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("listen client udp: %v", err)
		}
		defer clientUDP.Close()
		clientPort := uint16(clientUDP.LocalAddr().(*net.UDPAddr).Port)

		tcpConn, relayAddr := doUDPAssociate(t, l.Addr().String(), "", "", clientPort)
		tcpConns = append(tcpConns, tcpConn)
		if relayAddr.Port != fixedPort {
			t.Fatalf("association %d: expected fixed port %d, got %d", i, fixedPort, relayAddr.Port)
		}

		if _, err := clientUDP.WriteToUDP(makeSOCKS5UDPPacket(echoAddr, []byte("ping")), relayAddr); err != nil {
			t.Fatalf("write udp: %v", err)
		}
		resp := make([]byte, 1024)
		_ = clientUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := clientUDP.ReadFromUDP(resp)
		if err != nil {
			t.Fatalf("association %d: read udp resp: %v", i, err)
		}
		if _, payload, err := parseUDPPacket(resp[:n]); err != nil || string(payload) != "ping" {
			t.Fatalf("association %d: unexpected payload %q err=%v", i, payload, err)
		}
	}

	for _, c := range tcpConns {
		_ = c.Close()
	}
	serveWG.Wait()

	serv.sharedUDPMu.Lock()
	lazy := len(serv.udpRelays)
	serv.sharedUDPMu.Unlock()
	if lazy != 0 {
		t.Fatal("lazy shared relay not released after last association closed")
	}
	// The port must be free again.
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: fixedPort})
	if err != nil {
		t.Fatalf("fixed port not released: %v", err)
	}
	_ = c.Close()
}

// An association started under Serve must keep relaying after Serve returns,
// and the fixed port must be released once that association ends.
func TestUDPAssociate_FixedBindPort_OutlivesServe(t *testing.T) {
	_, echoAddr := startUDPEchoServer(t)

	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("probe udp port: %v", err)
	}
	fixedPort := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()

	serv, err := New(&Config{BindPort: fixedPort, Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- serv.Serve(l) }()

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	defer clientUDP.Close()
	clientPort := uint16(clientUDP.LocalAddr().(*net.UDPAddr).Port)

	tcpConn, relayAddr := doUDPAssociate(t, l.Addr().String(), "", "", clientPort)

	_ = l.Close()
	select {
	case <-serveDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return after listener close")
	}

	if _, err := clientUDP.WriteToUDP(makeSOCKS5UDPPacket(echoAddr, []byte("still here")), relayAddr); err != nil {
		t.Fatalf("write udp: %v", err)
	}
	resp := make([]byte, 1024)
	_ = clientUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := clientUDP.ReadFromUDP(resp)
	if err != nil {
		t.Fatalf("relay stopped after Serve returned: %v", err)
	}
	if _, payload, err := parseUDPPacket(resp[:n]); err != nil || string(payload) != "still here" {
		t.Fatalf("unexpected payload %q err=%v", payload, err)
	}

	_ = tcpConn.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		serv.sharedUDPMu.Lock()
		remaining := len(serv.udpRelays)
		serv.sharedUDPMu.Unlock()
		if remaining == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("shared relay not released after last association closed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: fixedPort})
	if err != nil {
		t.Fatalf("fixed port not released: %v", err)
	}
	_ = c.Close()
}

// Serve on a wildcard listener opens one wildcard relay up front, so datagrams
// to any local address (e.g. a BindIP on another interface) are received.
func TestUDPAssociate_FixedBindPort_WildcardListener(t *testing.T) {
	_, echoAddr := startUDPEchoServer(t)

	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("probe udp port: %v", err)
	}
	fixedPort := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()

	serv, err := New(&Config{BindPort: fixedPort, Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	l, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	go func() { _ = serv.Serve(l) }()

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	defer clientUDP.Close()
	clientPort := uint16(clientUDP.LocalAddr().(*net.UDPAddr).Port)

	port := l.Addr().(*net.TCPAddr).Port
	tcpConn, relayAddr := doUDPAssociate(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), "", "", clientPort)
	defer tcpConn.Close()

	serv.sharedUDPMu.Lock()
	_, wildcard := serv.udpRelays[""]
	_, local := serv.udpRelays["127.0.0.1"]
	serv.sharedUDPMu.Unlock()
	if !wildcard || local {
		t.Fatalf("expected a single wildcard relay, got wildcard=%v local=%v", wildcard, local)
	}

	if _, err := clientUDP.WriteToUDP(makeSOCKS5UDPPacket(echoAddr, []byte("w")), relayAddr); err != nil {
		t.Fatalf("write udp: %v", err)
	}
	resp := make([]byte, 1024)
	_ = clientUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := clientUDP.ReadFromUDP(resp)
	if err != nil {
		t.Fatalf("read udp resp: %v", err)
	}
	if _, payload, err := parseUDPPacket(resp[:n]); err != nil || string(payload) != "w" {
		t.Fatalf("unexpected payload %q err=%v", payload, err)
	}
}

// Serve on a dual-stack [::] listener with fixed BindPort must relay IPv4
// clients cleanly through ReadFromUDPAddrPort / WriteToUDPAddrPort.
func TestUDPAssociate_FixedBindPort_DualStackWildcard(t *testing.T) {
	_, echoAddr := startUDPEchoServer(t)

	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Skipf("dual-stack tcp listen unavailable: %v", err)
	}
	defer l.Close()

	probe, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6unspecified, Port: 0})
	if err != nil {
		t.Skipf("dual-stack udp listen unavailable: %v", err)
	}
	fixedPort := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()

	serv, err := New(&Config{BindPort: fixedPort, Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	go func() { _ = serv.Serve(l) }()

	clientUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	defer clientUDP.Close()
	clientPort := uint16(clientUDP.LocalAddr().(*net.UDPAddr).Port)

	port := l.Addr().(*net.TCPAddr).Port
	tcpConn, relayAddr := doUDPAssociate(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), "", "", clientPort)
	defer tcpConn.Close()

	if _, err := clientUDP.WriteToUDP(makeSOCKS5UDPPacket(echoAddr, []byte("dualstack")), relayAddr); err != nil {
		t.Fatalf("write udp: %v", err)
	}
	resp := make([]byte, 1024)
	_ = clientUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := clientUDP.ReadFromUDP(resp)
	if err != nil {
		t.Fatalf("read udp resp on dual-stack wildcard relay: %v", err)
	}
	if _, payload, err := parseUDPPacket(resp[:n]); err != nil || string(payload) != "dualstack" {
		t.Fatalf("unexpected payload %q err=%v", payload, err)
	}
}

func TestUDPAssociate_FixedBindPort_MultipleUnboundSessionsSameIP(t *testing.T) {
	_, echoAddr := startUDPEchoServer(t)

	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("probe udp port: %v", err)
	}
	fixedPort := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()

	serv, err := New(&Config{BindPort: fixedPort, Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()
	go func() { _ = serv.Serve(l) }()

	// Two sessions from the same IP, both with DST.PORT = 0 (unbound).
	tcp1, relay1 := doUDPAssociate(t, l.Addr().String(), "", "", 0)
	defer tcp1.Close()
	tcp2, relay2 := doUDPAssociate(t, l.Addr().String(), "", "", 0)
	defer tcp2.Close()

	c1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen c1: %v", err)
	}
	defer c1.Close()
	c2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen c2: %v", err)
	}
	defer c2.Close()

	for _, tc := range []struct {
		c     *net.UDPConn
		relay *net.UDPAddr
		msg   string
	}{
		{c1, relay1, "from-c1"},
		{c2, relay2, "from-c2"},
		{c1, relay1, "from-c1-again"},
		{c2, relay2, "from-c2-again"},
	} {
		if _, err := tc.c.WriteToUDP(makeSOCKS5UDPPacket(echoAddr, []byte(tc.msg)), tc.relay); err != nil {
			t.Fatalf("write %s: %v", tc.msg, err)
		}
		resp := make([]byte, 512)
		_ = tc.c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := tc.c.ReadFromUDP(resp)
		if err != nil {
			t.Fatalf("read %s: %v", tc.msg, err)
		}
		if _, payload, err := parseUDPPacket(resp[:n]); err != nil || string(payload) != tc.msg {
			t.Fatalf("unexpected payload %q want %q err=%v", payload, tc.msg, err)
		}
	}
}

func TestUDPSession_TargetLRUEvictionAndExpiry(t *testing.T) {
	serv, _ := New(&Config{
		UDPTimeout: 50 * time.Millisecond,
		Logger:     log.New(io.Discard, "", 0),
	})
	u := newUDPSession(serv, t.Context(), &Request{}, netip.MustParseAddr("127.0.0.1"), 12345, nil)

	base := time.Now()
	makeTarget := func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i & 0xff)}), uint16(1000+(i%50000)))
	}

	u.mu.Lock()
	for i := range maxUDPTargetsPerSession {
		u.touchOrInsertTargetLocked(makeTarget(i), base.Add(time.Duration(i)*time.Microsecond))
	}
	if len(u.targets) != maxUDPTargetsPerSession {
		t.Fatalf("expected %d targets, got %d", maxUDPTargetsPerSession, len(u.targets))
	}

	// Touch target 0 so it moves to the MRU head; target 1 becomes the LRU tail.
	t0 := makeTarget(0)
	t1 := makeTarget(1)
	u.touchOrInsertTargetLocked(t0, base.Add(2*time.Millisecond))

	// Insert one more non-expired target -> target 1 must be evicted, target 0 preserved.
	tNew := makeTarget(maxUDPTargetsPerSession + 1)
	u.touchOrInsertTargetLocked(tNew, base.Add(3*time.Millisecond))
	if len(u.targets) != maxUDPTargetsPerSession {
		t.Fatalf("expected cap %d, got %d", maxUDPTargetsPerSession, len(u.targets))
	}
	if _, ok := u.targets[t0]; !ok {
		t.Fatal("expected recently touched target 0 to remain")
	}
	if _, ok := u.targets[t1]; ok {
		t.Fatal("expected LRU target 1 to be evicted")
	}
	if _, ok := u.targets[tNew]; !ok {
		t.Fatal("expected new target to be present")
	}

	// Advance time past UDPTimeout -> all old entries should expire on next insert.
	tFresh := makeTarget(maxUDPTargetsPerSession + 2)
	u.touchOrInsertTargetLocked(tFresh, base.Add(200*time.Millisecond))
	if len(u.targets) != 1 {
		t.Fatalf("expected expired targets to be purged leaving 1 entry, got %d", len(u.targets))
	}
	if _, ok := u.targets[tFresh]; !ok {
		t.Fatal("expected fresh target to remain")
	}
	u.mu.Unlock()
}

func TestUDPAssociate_PipelinedBytesTerminateImmediately(t *testing.T) {
	serv, err := New(&Config{Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer l.Close()

	done := make(chan error, 1)
	go func() {
		conn, acceptErr := l.Accept()
		if acceptErr != nil {
			done <- acceptErr
			return
		}
		done <- serv.ServeConn(conn)
	}()

	tcpConn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer tcpConn.Close()

	// Pipeline auth + UDP ASSOCIATE + unexpected extra byte in one write.
	var buf bytes.Buffer
	buf.Write([]byte{socks5Version, 1, AuthMethodNoAuth})
	buf.Write([]byte{socks5Version, CommandAssociate, 0, AddressIPv4, 0, 0, 0, 0, 0, 0})
	buf.WriteByte('X') // unexpected payload on TCP control conn
	if _, err := tcpConn.Write(buf.Bytes()); err != nil {
		t.Fatalf("write: %v", err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected clean association teardown on pipelined extra byte, got: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("UDP ASSOCIATE did not terminate when unexpected bytes were pipelined")
	}
}
