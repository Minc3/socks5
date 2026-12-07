package socks5

import (
	"bytes"
	"encoding/binary"
	"io"
	"log"
	"net"
	"net/netip"
	"testing"
)

func BenchmarkIsPrivateOrSpecialIP(b *testing.B) {
	cases := []struct {
		name string
		ip   net.IP
	}{
		{"IPv4Public", net.ParseIP("93.184.216.34")},
		{"IPv4Private", net.ParseIP("10.0.0.1")},
		{"IPv4Metadata", net.ParseIP("169.254.169.254")},
		{"IPv6Public", net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")},
		{"IPv6MappedLoopback", net.ParseIP("::ffff:127.0.0.1")},
		{"IPv6_6to4Public", net.ParseIP("2002:0808:0808::1")},
		{"IPv6_TeredoPublic", net.ParseIP("2001:0:808:808::fefe:fefe")},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				_ = IsPrivateOrSpecialIP(tc.ip)
			}
		})
	}
}

func BenchmarkAuth_NoAuth(b *testing.B) {
	s, _ := New(&Config{Logger: log.New(io.Discard, "", 0)})
	reqBytes := []byte{1, AuthMethodNoAuth}
	var req bytes.Reader
	b.ReportAllocs()
	for b.Loop() {
		req.Reset(reqBytes)
		if _, err := s.authenticate(io.Discard, &req); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuth_UserPass(b *testing.B) {
	s, _ := New(&Config{
		Credentials: StaticCredentials{"alice": "s3cr3t-password"},
		Logger:      log.New(io.Discard, "", 0),
	})
	reqBytes := []byte{
		2, AuthMethodNoAuth, AuthMethodUserPass,
		1, 5, 'a', 'l', 'i', 'c', 'e',
		15, 's', '3', 'c', 'r', '3', 't', '-', 'p', 'a', 's', 's', 'w', 'o', 'r', 'd',
	}
	var req bytes.Reader
	b.ReportAllocs()
	for b.Loop() {
		req.Reset(reqBytes)
		if _, err := s.authenticate(io.Discard, &req); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNewRequest_IPv4(b *testing.B) {
	raw := []byte{5, CommandConnect, 0, AddressIPv4, 93, 184, 216, 34, 0x01, 0xbb}
	var r bytes.Reader
	b.ReportAllocs()
	for b.Loop() {
		r.Reset(raw)
		if _, err := NewRequest(&r); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkNewRequest_Domain(b *testing.B) {
	raw := []byte{5, CommandConnect, 0, AddressDomainName, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 0x01, 0xbb}
	var r bytes.Reader
	b.ReportAllocs()
	for b.Loop() {
		r.Reset(raw)
		if _, err := NewRequest(&r); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSendReply(b *testing.B) {
	addr := &AddrSpec{IP: net.IPv4(127, 0, 0, 1), Port: 1080}
	b.ReportAllocs()
	for b.Loop() {
		if err := sendReply(io.Discard, ReplySucceeded, addr); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseUDPPacket_IPv4(b *testing.B) {
	pkt := []byte{0, 0, 0, AddressIPv4, 127, 0, 0, 1, 0, 53, 'h', 'e', 'l', 'l', 'o'}
	b.ReportAllocs()
	for b.Loop() {
		if _, _, err := parseUDPPacket(pkt); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBuildUDPHeader_IPv4(b *testing.B) {
	var buf [maxUDPHeaderSize]byte
	remote := netip.MustParseAddrPort("127.0.0.1:5353")
	b.ReportAllocs()
	for b.Loop() {
		if _, err := buildUDPHeader(buf[:], remote); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTCPConnect_BulkUpload(b *testing.B) {
	// Measure client -> proxy -> target upload throughput (tests splice vs 4KB bufio loop).
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer targetLn.Close()

	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()
	targetAddr := targetLn.Addr().(*net.TCPAddr)

	serv, err := New(&Config{Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		b.Fatal(err)
	}
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer socksLn.Close()
	go func() { _ = serv.Serve(socksLn) }()

	conn, err := net.Dial("tcp", socksLn.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer conn.Close()

	// Complete handshake once
	var hs bytes.Buffer
	hs.Write([]byte{5, 1, AuthMethodNoAuth})
	hs.Write([]byte{5, CommandConnect, 0, AddressIPv4, 127, 0, 0, 1})
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], uint16(targetAddr.Port))
	hs.Write(port[:])
	if _, err := conn.Write(hs.Bytes()); err != nil {
		b.Fatal(err)
	}
	reply := make([]byte, 12)
	if _, err := io.ReadFull(conn, reply); err != nil {
		b.Fatal(err)
	}

	const chunkSize = 256 * 1024
	payload := make([]byte, chunkSize)
	b.SetBytes(chunkSize)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := conn.Write(payload); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUDPSession_TargetEviction(b *testing.B) {
	serv, _ := New(&Config{Logger: log.New(io.Discard, "", 0)})
	u := newUDPSession(
		serv,
		b.Context(),
		&Request{RemoteAddr: &AddrSpec{IP: net.IPv4(127, 0, 0, 1), Port: 10000}},
		netip.MustParseAddr("127.0.0.1"),
		10000,
		nil,
	)
	// Pre-populate outbound4 with a dummy UDPConn so ListenUDP isn't called during bench.
	dummy, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		b.Fatal(err)
	}
	defer dummy.Close()
	u.outbound4 = dummy

	// Pre-fill table to maxUDPTargetsPerSession
	for i := 1; i <= maxUDPTargetsPerSession; i++ {
		ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i & 0xff)}), uint16(1000+i))
		if _, err := u.getOrCreateOutbound(ap); err != nil {
			b.Fatal(err)
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	i := maxUDPTargetsPerSession + 1
	for b.Loop() {
		ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte((i >> 8) & 0xff), byte(i & 0xff)}), uint16(1000+(i%60000)))
		if _, err := u.getOrCreateOutbound(ap); err != nil {
			b.Fatal(err)
		}
		i++
	}
}

func BenchmarkSharedUDPRelay_FindSession(b *testing.B) {
	serv, _ := New(&Config{Logger: log.New(io.Discard, "", 0)})
	relay := &sharedUDPRelay{
		server:  serv,
		bound:   make(map[netip.AddrPort]*udpSession),
		unbound: make(map[netip.Addr][]*udpSession),
	}
	clientIP := netip.MustParseAddr("127.0.0.1")
	const numSessions = 100
	for i := range numSessions {
		port := uint16(20000 + i)
		s := newUDPSession(serv, b.Context(), &Request{}, clientIP, port, nil)
		relay.bound[netip.AddrPortFrom(clientIP, port)] = s
	}
	targetSrc := netip.AddrPortFrom(clientIP, 20000+numSessions-1)

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if s := relay.findSession(targetSrc); s == nil {
			b.Fatal("session not found")
		}
	}
}
