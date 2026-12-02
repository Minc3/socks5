package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// maxUDPPacketSize accommodates the maximum possible IPv4/IPv6 UDP payload.
	maxUDPPacketSize = 65535
	// maxUDPHeaderSize is the maximum SOCKS5 UDP header size:
	// RSV(2) + FRAG(1) + ATYP(1) + IPv6(16) + PORT(2) = 22 bytes.
	maxUDPHeaderSize = 22
	// maxUDPTargetsPerSession bounds the per-association allowed-target table
	// to prevent memory exhaustion.
	maxUDPTargetsPerSession = 1024
	// sharedUDPSessionQueueSize bounds queued packets per session on a shared BindPort.
	sharedUDPSessionQueueSize = 64
)

// ErrUDPFragmentNoSupported is returned when a SOCKS5 UDP datagram has a non-zero FRAG field.
var ErrUDPFragmentNoSupported = errors.New("UDP fragmentation is not supported")

var udpPacketBufferPool = sync.Pool{
	New: func() any {
		buf := make([]byte, maxUDPPacketSize+maxUDPHeaderSize)
		return &buf
	},
}

func getUDPPacketBuffer() *[]byte {
	return udpPacketBufferPool.Get().(*[]byte)
}

func putUDPPacketBuffer(p *[]byte) {
	if p == nil {
		return
	}
	if cap(*p) < maxUDPPacketSize+maxUDPHeaderSize {
		return
	}
	*p = (*p)[:maxUDPPacketSize+maxUDPHeaderSize]
	udpPacketBufferPool.Put(p)
}

/*********************************************************
    SOCKS5 UDP Request / Response Header (RFC 1928 §7):
    +----+------+------+----------+----------+----------+
    |RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
    +----+------+------+----------+----------+----------+
    | 2  |  1   |  1   | Variable |    2     | Variable |
    +----+------+------+----------+----------+----------+
**********************************************************/

func parseUDPPacket(packet []byte) (*AddrSpec, []byte, error) {
	if len(packet) < 4 {
		return nil, nil, fmt.Errorf("short UDP packet header: %d bytes", len(packet))
	}
	if packet[0] != 0x00 || packet[1] != 0x00 {
		return nil, nil, fmt.Errorf("invalid SOCKS5 UDP reserved bytes: %x%x", packet[0], packet[1])
	}
	if packet[2] != 0x00 {
		return nil, nil, ErrUDPFragmentNoSupported
	}

	dest := &AddrSpec{}
	pos := 4

	switch packet[3] {
	case AddressIPv4:
		if len(packet) < pos+4+2 {
			return nil, nil, fmt.Errorf("short UDP IPv4 header: %d bytes", len(packet))
		}
		dest.IP = append(net.IP(nil), packet[pos:pos+4]...)
		pos += 4

	case AddressIPv6:
		if len(packet) < pos+16+2 {
			return nil, nil, fmt.Errorf("short UDP IPv6 header: %d bytes", len(packet))
		}
		dest.IP = append(net.IP(nil), packet[pos:pos+16]...)
		pos += 16

	case AddressDomainName:
		if len(packet) < pos+1 {
			return nil, nil, fmt.Errorf("short UDP domain header: %d bytes", len(packet))
		}
		addrLen := int(packet[pos])
		pos++
		if addrLen == 0 {
			return nil, nil, errors.New("empty UDP domain name")
		}
		if len(packet) < pos+addrLen+2 {
			return nil, nil, fmt.Errorf("short UDP domain address: %d bytes", len(packet))
		}
		dest.FQDN = string(packet[pos : pos+addrLen])
		pos += addrLen

	default:
		return nil, nil, errUnrecognizedAddrType
	}

	dest.Port = int(binary.BigEndian.Uint16(packet[pos : pos+2]))
	pos += 2
	if dest.Port == 0 {
		return nil, nil, errors.New("invalid UDP destination port: 0")
	}

	return dest, packet[pos:], nil
}

// buildUDPHeader writes the SOCKS5 UDP response header right-aligned into dst[:maxUDPHeaderSize]
// so payload bytes placed at dst[maxUDPHeaderSize:] require no extra copy.
// It returns the starting offset within dst.
func buildUDPHeader(dst []byte, remote netip.AddrPort) (int, error) {
	if len(dst) < maxUDPHeaderSize {
		return 0, errors.New("UDP header buffer too small")
	}
	addr := remote.Addr().Unmap()
	port := remote.Port()

	if addr.Is4() {
		const headerLen = 10
		start := maxUDPHeaderSize - headerLen
		dst[start] = 0x00
		dst[start+1] = 0x00
		dst[start+2] = 0x00
		dst[start+3] = AddressIPv4
		ip4 := addr.As4()
		copy(dst[start+4:start+8], ip4[:])
		binary.BigEndian.PutUint16(dst[start+8:start+10], port)
		return start, nil
	}
	if addr.Is6() {
		dst[0] = 0x00
		dst[1] = 0x00
		dst[2] = 0x00
		dst[3] = AddressIPv6
		ip16 := addr.As16()
		copy(dst[4:20], ip16[:])
		binary.BigEndian.PutUint16(dst[20:22], port)
		return 0, nil
	}
	return 0, fmt.Errorf("invalid remote UDP address: %v", remote)
}

func cloneUDPAddr(a *net.UDPAddr) *net.UDPAddr {
	if a == nil {
		return nil
	}
	return &net.UDPAddr{
		IP:   append(net.IP(nil), a.IP...),
		Port: a.Port,
		Zone: a.Zone,
	}
}

func addrIPFromNetAddr(a net.Addr) net.IP {
	if a == nil {
		return nil
	}
	switch v := a.(type) {
	case *net.TCPAddr:
		return v.IP
	case *net.UDPAddr:
		return v.IP
	default:
		host, _, err := net.SplitHostPort(a.String())
		if err != nil {
			return nil
		}
		// net.ParseIP rejects zoned hosts; the zone is recovered separately by
		// addrZoneFromNetAddr.
		if i := strings.LastIndexByte(host, '%'); i >= 0 {
			host = host[:i]
		}
		return net.ParseIP(host)
	}
}

// addrZoneFromNetAddr returns the IPv6 zone of a, if any. Binding a link-local
// address requires its zone, which addrIPFromNetAddr drops.
func addrZoneFromNetAddr(a net.Addr) string {
	switch v := a.(type) {
	case *net.TCPAddr:
		return v.Zone
	case *net.UDPAddr:
		return v.Zone
	case nil:
		return ""
	default:
		host, _, err := net.SplitHostPort(a.String())
		if err != nil {
			return ""
		}
		if i := strings.LastIndexByte(host, '%'); i >= 0 {
			return host[i+1:]
		}
		return ""
	}
}

func netipFromNetIP(ip net.IP) (netip.Addr, bool) {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// udpSession manages a single authenticated SOCKS5 UDP ASSOCIATE session.
// It strictly restricts UDP traffic to the authenticated TCP client's IP (and port),
// enforces RuleSet/Rewriter on every target, and drops unsolicited inbound datagrams.
type udpSession struct {
	server     *Server
	ctx        context.Context
	cancel     context.CancelFunc
	authCtx    *AuthContext
	remoteAddr *AddrSpec
	clientIP   netip.Addr
	replyFn    func(data []byte, dst *net.UDPAddr) error

	mu         sync.Mutex
	clientPort uint16
	clientAddr *net.UDPAddr
	outbound4  *net.UDPConn
	outbound6  *net.UDPConn
	targets    map[netip.AddrPort]time.Time
	closed     bool

	inCh chan sharedUDPPacket
	done chan struct{}
	wg   sync.WaitGroup
}

func newUDPSession(
	s *Server,
	parentCtx context.Context,
	req *Request,
	clientIP netip.Addr,
	expectedClientPort uint16,
	replyFn func(data []byte, dst *net.UDPAddr) error,
) *udpSession {
	ctx, cancel := context.WithCancel(parentCtx)
	return &udpSession{
		server:     s,
		ctx:        ctx,
		cancel:     cancel,
		authCtx:    req.AuthContext,
		remoteAddr: req.RemoteAddr,
		clientIP:   clientIP,
		clientPort: expectedClientPort,
		replyFn:    replyFn,
		targets:    make(map[netip.AddrPort]time.Time),
		done:       make(chan struct{}),
	}
}

func (u *udpSession) isClosed() bool {
	u.mu.Lock()
	closed := u.closed
	u.mu.Unlock()
	return closed
}

func (u *udpSession) Close() {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	u.closed = true
	out4 := u.outbound4
	out6 := u.outbound6
	u.mu.Unlock()

	close(u.done)
	u.cancel()

	if out4 != nil {
		_ = out4.Close()
	}
	if out6 != nil {
		_ = out6.Close()
	}
	u.wg.Wait()
}

func (u *udpSession) matchAndBindClient(src *net.UDPAddr) bool {
	if src == nil {
		return false
	}
	srcIP, ok := netipFromNetIP(src.IP)
	if !ok || srcIP != u.clientIP {
		return false
	}
	if src.Port <= 0 || src.Port > 65535 {
		return false
	}
	port := uint16(src.Port)

	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return false
	}
	if u.clientPort == 0 {
		u.clientPort = port
		u.clientAddr = cloneUDPAddr(src)
		return true
	}
	if u.clientPort != port {
		return false
	}
	if u.clientAddr == nil {
		u.clientAddr = cloneUDPAddr(src)
	}
	return true
}

func (u *udpSession) handleClientPacket(packet []byte, src *net.UDPAddr) {
	if !u.matchAndBindClient(src) {
		return
	}

	target, payload, err := parseUDPPacket(packet)
	if err != nil {
		u.server.logf("udp socks: Failed to parse UDP packet header: %v", err)
		return
	}

	ctx := u.ctx
	if target.FQDN != "" {
		resolveCtx, cancel := u.server.withDialTimeout(ctx)
		defer cancel()
		_ctx, ip, resolveErr := u.server.config.Resolver.Resolve(resolveCtx, target.FQDN)
		if resolveErr != nil {
			u.server.logf("udp socks: Failed to resolve destination %q: %v", target.FQDN, resolveErr)
			return
		}
		if _ctx != nil {
			ctx = _ctx
		}
		target.IP = ip
	}

	udpReq := &Request{
		Version:      socks5Version,
		Command:      CommandAssociate,
		AuthContext:  u.authCtx,
		RemoteAddr:   u.remoteAddr,
		DestAddr:     target,
		realDestAddr: target,
	}
	if u.server.config.Rewriter != nil {
		_ctx, rewritten := u.server.config.Rewriter.Rewrite(ctx, udpReq)
		if _ctx != nil {
			ctx = _ctx
		}
		if rewritten != nil {
			udpReq.realDestAddr = rewritten
		}
	}

	realDest := udpReq.RealDestAddr()
	if realDest == nil || realDest.Port <= 0 || realDest.Port > 65535 {
		return
	}

	// Resolve an FQDN-only rewritten destination with the configured Resolver
	// before evaluating rules, so RuleSets see the IP that will actually be used.
	if len(realDest.IP) == 0 && realDest.FQDN != "" {
		resolveCtx, cancel := u.server.withDialTimeout(ctx)
		defer cancel()
		_ctx, ip, resolveErr := u.server.config.Resolver.Resolve(resolveCtx, realDest.FQDN)
		if resolveErr != nil {
			u.server.logf("udp socks: Failed to resolve rewritten destination %q: %v", realDest.FQDN, resolveErr)
			return
		}
		if _ctx != nil {
			// Keep values attached by the Resolver for Rules. The context stays
			// live (and tied to the session) until this packet is handled.
			ctx = _ctx
		}
		resolved := *realDest
		resolved.IP = ip
		realDest = &resolved
		udpReq.realDestAddr = realDest
	}

	if u.server.config.Rules != nil {
		_, allowed := u.server.config.Rules.Allow(ctx, udpReq)
		if !allowed {
			u.server.logf("udp socks: UDP packet to %v blocked by rules", realDest)
			return
		}
	}

	targetAddr, ok := netipFromNetIP(realDest.IP)
	if !ok || targetAddr.IsUnspecified() {
		return
	}
	targetAddrPort := netip.AddrPortFrom(targetAddr, uint16(realDest.Port))

	outbound, err := u.getOrCreateOutbound(targetAddrPort)
	if err != nil {
		u.server.logf("udp socks: Failed to prepare outbound UDP socket: %v", err)
		return
	}
	if outbound == nil {
		return
	}

	if _, err := outbound.WriteToUDPAddrPort(payload, targetAddrPort); err != nil && !u.isClosed() {
		u.server.logf("udp socks: Failed to write UDP data to %s: %v", targetAddrPort, err)
	}
}

func (u *udpSession) getOrCreateOutbound(target netip.AddrPort) (*net.UDPConn, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	if u.closed {
		return nil, nil
	}

	now := time.Now()
	if _, exists := u.targets[target]; !exists && len(u.targets) >= maxUDPTargetsPerSession {
		u.evictTargetsLocked(now)
	}
	u.targets[target] = now

	if target.Addr().Is4() {
		if u.outbound4 == nil {
			c, err := net.ListenUDP("udp4", nil)
			if err != nil {
				return nil, err
			}
			u.outbound4 = c
			u.wg.Add(1)
			go u.readOutbound(c)
		}
		return u.outbound4, nil
	}

	if u.outbound6 == nil {
		c, err := net.ListenUDP("udp6", nil)
		if err != nil {
			return nil, err
		}
		u.outbound6 = c
		u.wg.Add(1)
		go u.readOutbound(c)
	}
	return u.outbound6, nil
}

func (u *udpSession) evictTargetsLocked(now time.Time) {
	timeout := u.server.udpTimeout()
	if timeout > 0 {
		for k, ts := range u.targets {
			if now.Sub(ts) > timeout {
				delete(u.targets, k)
			}
		}
	}
	if len(u.targets) < maxUDPTargetsPerSession {
		return
	}
	// Evict the oldest target entry to enforce the hard cap.
	var oldestKey netip.AddrPort
	var oldestTime time.Time
	first := true
	for k, ts := range u.targets {
		if first || ts.Before(oldestTime) {
			oldestKey = k
			oldestTime = ts
			first = false
		}
	}
	if !first {
		delete(u.targets, oldestKey)
	}
}

func (u *udpSession) readOutbound(outbound *net.UDPConn) {
	defer u.wg.Done()

	bufPtr := getUDPPacketBuffer()
	defer putUDPPacketBuffer(bufPtr)
	buf := *bufPtr

	for {
		n, remote, err := outbound.ReadFromUDPAddrPort(buf[maxUDPHeaderSize:])
		if err != nil {
			if u.isClosed() || errors.Is(err, net.ErrClosed) {
				return
			}
			u.server.logf("udp socks: Failed to read UDP response: %v", err)
			continue
		}

		remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())

		u.mu.Lock()
		if u.closed || u.clientAddr == nil {
			u.mu.Unlock()
			return
		}
		lastSeen, known := u.targets[remote]
		timeout := u.server.udpTimeout()
		if !known || (timeout > 0 && time.Since(lastSeen) > timeout) {
			if known {
				delete(u.targets, remote)
			}
			u.mu.Unlock()
			continue
		}
		u.targets[remote] = time.Now()
		clientAddr := u.clientAddr
		u.mu.Unlock()

		start, err := buildUDPHeader(buf[:maxUDPHeaderSize], remote)
		if err != nil {
			u.server.logf("udp socks: Failed to build UDP response header: %v", err)
			continue
		}

		if err := u.replyFn(buf[start:maxUDPHeaderSize+n], clientAddr); err != nil && !u.isClosed() {
			u.server.logf("udp socks: Failed to send UDP response back to client: %v", err)
		}
	}
}

type sharedUDPPacket struct {
	buf *[]byte
	n   int
	src *net.UDPAddr
}

// sharedUDPRelay multiplexes authenticated UDP ASSOCIATE sessions onto a single
// configured BindPort while dropping all unauthenticated packets.
type sharedUDPRelay struct {
	server *Server
	conn   *net.UDPConn
	port   int

	// key is the relay's entry in Server.udpRelays. refs counts its holders
	// (a running Serve and each active association); both are guarded by
	// Server.sharedUDPMu, and the relay is stopped when refs drops to zero.
	key  string
	refs int

	mu       sync.RWMutex
	sessions map[netip.Addr][]*udpSession
	wg       sync.WaitGroup
}

// listenSharedUDP opens and starts serving a shared relay socket without
// publishing it on the Server.
func (s *Server) listenSharedUDP(listenIP net.IP, zone string, port int) (*sharedUDPRelay, error) {
	c, err := net.ListenUDP("udp", &net.UDPAddr{
		IP:   listenIP,
		Port: port,
		Zone: zone,
	})
	if err != nil {
		return nil, err
	}
	relay := &sharedUDPRelay{
		server:   s,
		conn:     c,
		port:     c.LocalAddr().(*net.UDPAddr).Port,
		sessions: make(map[netip.Addr][]*udpSession),
	}
	relay.wg.Add(1)
	go relay.serve()
	return relay, nil
}

// relayKey normalizes a listen IP into a Server.udpRelays key. All forms of the
// unspecified address share the wildcard key "", since they bind the same
// socket. The zone is part of the key, as the same link-local address on
// different interfaces needs a distinct socket.
func relayKey(ip net.IP, zone string) string {
	if len(ip) == 0 || ip.IsUnspecified() {
		return ""
	}
	if zone != "" {
		return ip.String() + "%" + zone
	}
	return ip.String()
}

// acquireSharedUDP returns a reference to the shared relay for the fixed
// BindPort that serves listenIP, opening one if none is running. A wildcard
// relay (opened by Serve on 0.0.0.0/::) serves every address. Relays are reference
// counted across Serve and associations, so an association keeps working after
// Serve returns, and a relay opened for direct ServeConn use is closed once its
// last association ends. The returned release func must be called exactly once
// the holder is done; extra calls are ignored.
func (s *Server) acquireSharedUDP(listenIP net.IP, zone string) (*sharedUDPRelay, func(), error) {
	s.sharedUDPMu.Lock()
	defer s.sharedUDPMu.Unlock()

	key := relayKey(listenIP, zone)
	relay := s.udpRelays[key]
	if relay == nil {
		relay = s.udpRelays[""]
	}
	if relay == nil {
		var err error
		relay, err = s.listenSharedUDP(listenIP, zone, s.config.BindPort)
		if err != nil {
			return nil, nil, err
		}
		relay.key = key
		if s.udpRelays == nil {
			s.udpRelays = make(map[string]*sharedUDPRelay)
		}
		s.udpRelays[key] = relay
	}

	relay.refs++
	var once sync.Once
	release := func() {
		once.Do(func() {
			s.sharedUDPMu.Lock()
			relay.refs--
			stop := relay.refs == 0
			if stop {
				if s.udpRelays[relay.key] == relay {
					delete(s.udpRelays, relay.key)
				}
				// Close while holding the lock so a concurrent acquire cannot
				// race to rebind the same port before it is released.
				_ = relay.conn.Close()
			}
			s.sharedUDPMu.Unlock()
			if stop {
				relay.wg.Wait()
			}
		})
	}
	return relay, release, nil
}

func (r *sharedUDPRelay) register(session *udpSession) {
	session.inCh = make(chan sharedUDPPacket, sharedUDPSessionQueueSize)
	session.wg.Add(1)
	go func() {
		defer session.wg.Done()
		for {
			select {
			case <-session.done:
				for {
					select {
					case pkt := <-session.inCh:
						putUDPPacketBuffer(pkt.buf)
					default:
						return
					}
				}
			case pkt := <-session.inCh:
				session.handleClientPacket((*pkt.buf)[:pkt.n], pkt.src)
				putUDPPacketBuffer(pkt.buf)
			}
		}
	}()

	r.mu.Lock()
	r.sessions[session.clientIP] = append(r.sessions[session.clientIP], session)
	r.mu.Unlock()
}

func (r *sharedUDPRelay) unregister(session *udpSession) {
	r.mu.Lock()
	list := r.sessions[session.clientIP]
	for i, s := range list {
		if s == session {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(r.sessions, session.clientIP)
	} else {
		r.sessions[session.clientIP] = list
	}
	r.mu.Unlock()
}

func (r *sharedUDPRelay) findSession(src *net.UDPAddr) *udpSession {
	srcIP, ok := netipFromNetIP(src.IP)
	if !ok || src.Port <= 0 || src.Port > 65535 {
		return nil
	}
	port := uint16(src.Port)

	r.mu.RLock()
	defer r.mu.RUnlock()

	list := r.sessions[srcIP]
	if len(list) == 0 {
		return nil
	}

	var unbound *udpSession
	for _, s := range list {
		s.mu.Lock()
		closed := s.closed
		boundPort := s.clientPort
		s.mu.Unlock()
		if closed {
			continue
		}
		if boundPort == port {
			return s
		}
		if boundPort == 0 && unbound == nil {
			unbound = s
		}
	}
	if unbound != nil {
		// Claim the unbound session atomically for this client port to avoid
		// racing with a second client from the same IP before worker dequeue.
		unbound.mu.Lock()
		if !unbound.closed && unbound.clientPort == 0 {
			unbound.clientPort = port
			unbound.clientAddr = cloneUDPAddr(src)
			unbound.mu.Unlock()
			return unbound
		}
		unbound.mu.Unlock()
	}
	return nil
}

func (r *sharedUDPRelay) serve() {
	defer r.wg.Done()

	for {
		bufPtr := getUDPPacketBuffer()
		n, src, err := r.conn.ReadFromUDP((*bufPtr)[:maxUDPPacketSize])
		if err != nil {
			putUDPPacketBuffer(bufPtr)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			r.server.logf("udp socks: Failed to accept UDP traffic: %v", err)
			continue
		}

		session := r.findSession(src)
		if session == nil {
			// Drop unauthenticated or unmatched UDP packets immediately.
			putUDPPacketBuffer(bufPtr)
			continue
		}

		pkt := sharedUDPPacket{
			buf: bufPtr,
			n:   n,
			src: cloneUDPAddr(src),
		}
		select {
		case session.inCh <- pkt:
		case <-session.done:
			putUDPPacketBuffer(bufPtr)
		default:
			putUDPPacketBuffer(bufPtr)
		}
	}
}

// handleAssociate handles a SOCKS5 UDP ASSOCIATE command (RFC 1928 §4 & §7).
func (s *Server) handleAssociate(ctx context.Context, conn net.Conn, req *Request) error {
	// Mark as initial handshake so rules like DenyPrivateIPs do not reject 0.0.0.0:0.
	req.associateHandshake = true

	_ctx, ok := s.config.Rules.Allow(ctx, req)
	if !ok {
		if err := sendReply(conn, ReplyRuleFailure, nil); err != nil {
			return fmt.Errorf("failed to send reply: %w", err)
		}
		return fmt.Errorf("associate to %v blocked by rules", req.DestAddr)
	}
	if _ctx != nil {
		ctx = _ctx
	}

	// Determine the authenticated client IP from the TCP control connection.
	var clientRawIP net.IP
	if req.RemoteAddr != nil && len(req.RemoteAddr.IP) > 0 {
		clientRawIP = req.RemoteAddr.IP
	} else {
		clientRawIP = addrIPFromNetAddr(conn.RemoteAddr())
	}
	clientIP, ok := netipFromNetIP(clientRawIP)
	if !ok || clientIP.IsUnspecified() {
		if err := sendReply(conn, ReplyServerFailure, nil); err != nil {
			return fmt.Errorf("failed to send reply: %w", err)
		}
		return errors.New("cannot determine client IP for UDP association")
	}

	// Only honor client-supplied port if DestAddr is unspecified or matches client's TCP IP.
	var expectedClientPort uint16
	if req.DestAddr != nil && req.DestAddr.Port > 0 && req.DestAddr.Port <= 65535 {
		if len(req.DestAddr.IP) == 0 || req.DestAddr.IP.IsUnspecified() {
			expectedClientPort = uint16(req.DestAddr.Port)
		} else if destIP, valid := netipFromNetIP(req.DestAddr.IP); valid && destIP == clientIP {
			expectedClientPort = uint16(req.DestAddr.Port)
		}
	}

	// Compute reply IP without mutating s.config.
	localIP := addrIPFromNetAddr(conn.LocalAddr())
	var replyIP net.IP
	switch {
	case len(s.config.BindIP) > 0 && !s.config.BindIP.IsUnspecified():
		replyIP = s.config.BindIP
	case len(localIP) > 0 && !localIP.IsUnspecified():
		replyIP = localIP
	default:
		replyIP = net.IPv4(127, 0, 0, 1)
	}

	listenIP := localIP
	// Keep the local zone so a link-local IPv6 local address can be bound.
	listenZone := addrZoneFromNetAddr(conn.LocalAddr())
	// Never bind the wildcard address: it would expose the relay on every
	// interface and clash with live specific-IP relays on a fixed BindPort.
	if len(listenIP) == 0 || listenIP.IsUnspecified() {
		listenZone = ""
		if len(s.config.BindIP) > 0 && !s.config.BindIP.IsUnspecified() {
			listenIP = s.config.BindIP
		} else {
			listenIP = net.IPv4(127, 0, 0, 1)
		}
	}

	// With a fixed BindPort, multiplex this authenticated session onto the
	// reference-counted shared relay (opened by Serve, or here on first use).
	if s.config.BindPort > 0 {
		relay, release, err := s.acquireSharedUDP(listenIP, listenZone)
		if err != nil {
			if replyErr := sendReply(conn, ReplyServerFailure, nil); replyErr != nil {
				return fmt.Errorf("failed to send reply: %w", replyErr)
			}
			return fmt.Errorf("failed to bind shared UDP relay on %s: %w", net.JoinHostPort(listenIP.String(), strconv.Itoa(s.config.BindPort)), err)
		}
		defer release()

		session := newUDPSession(s, ctx, req, clientIP, expectedClientPort, func(data []byte, dst *net.UDPAddr) error {
			_, err := relay.conn.WriteToUDP(data, dst)
			return err
		})
		relay.register(session)
		defer func() {
			relay.unregister(session)
			session.Close()
		}()

		bindAddr := AddrSpec{IP: replyIP, Port: relay.port}
		if err := sendReply(conn, ReplySucceeded, &bindAddr); err != nil {
			return fmt.Errorf("failed to send reply: %w", err)
		}

		waitControlConnClose(req.bufConn, conn)
		return nil
	}

	// Dedicated per-association ephemeral UDP relay socket (RFC 1928 standard, BindPort == 0).
	clientConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: listenIP, Zone: listenZone})
	if err != nil {
		if replyErr := sendReply(conn, ReplyServerFailure, nil); replyErr != nil {
			return fmt.Errorf("failed to send reply: %w", replyErr)
		}
		return fmt.Errorf("failed to bind UDP relay socket on %s: %w", listenIP, err)
	}

	actualPort := clientConn.LocalAddr().(*net.UDPAddr).Port
	session := newUDPSession(s, ctx, req, clientIP, expectedClientPort, func(data []byte, dst *net.UDPAddr) error {
		_, err := clientConn.WriteToUDP(data, dst)
		return err
	})

	var readerWG sync.WaitGroup
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		bufPtr := getUDPPacketBuffer()
		defer putUDPPacketBuffer(bufPtr)
		buf := *bufPtr

		for {
			n, src, readErr := clientConn.ReadFromUDP(buf[:maxUDPPacketSize])
			if readErr != nil {
				if session.isClosed() || errors.Is(readErr, net.ErrClosed) {
					return
				}
				s.logf("udp socks: Failed to read client UDP packet: %v", readErr)
				continue
			}
			session.handleClientPacket(buf[:n], src)
		}
	}()

	defer func() {
		// Cancel in-flight DNS lookups before closing clientConn and waiting on readerWG.
		session.cancel()
		_ = clientConn.Close()
		readerWG.Wait()
		session.Close()
	}()

	bindAddr := AddrSpec{IP: replyIP, Port: actualPort}
	if err := sendReply(conn, ReplySucceeded, &bindAddr); err != nil {
		return fmt.Errorf("failed to send reply: %w", err)
	}

	waitControlConnClose(req.bufConn, conn)
	return nil
}

// waitControlConnClose blocks until the TCP control connection closes, errors,
// or receives unexpected payload bytes.
func waitControlConnClose(bufConn io.Reader, conn net.Conn) {
	r := bufConn
	if r == nil {
		r = conn
	}
	var tmp [1]byte
	_, _ = r.Read(tmp[:])
}
