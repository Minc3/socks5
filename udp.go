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
	"sync/atomic"
	"time"
)

const (
	// maxUDPPacketSize accommodates the maximum possible IPv4/IPv6 UDP payload.
	maxUDPPacketSize = 65535
	// smallUDPPacketSize is the pooled buffer size for typical MTU-sized UDP
	// packets queued in a shared BindPort session, avoiding 64 KB amplification
	// per queued small packet.
	smallUDPPacketSize = 2048
	// maxUDPHeaderSize is the maximum SOCKS5 UDP header size:
	// RSV(2) + FRAG(1) + ATYP(1) + IPv6(16) + PORT(2) = 22 bytes.
	maxUDPHeaderSize = 22
	// maxUDPTargetsPerSession bounds the per-association allowed-target table
	// to prevent memory exhaustion.
	maxUDPTargetsPerSession = 1024
	// sharedUDPSessionQueueSize bounds queued packets per session on a shared BindPort.
	sharedUDPSessionQueueSize = 64
	// sharedUDPSessionQueueBytes bounds total queued payload bytes per session
	// on a shared BindPort to prevent memory exhaustion from jumbo packet floods.
	sharedUDPSessionQueueBytes = 256 * 1024
)

// ErrUDPFragmentNoSupported is returned when a SOCKS5 UDP datagram has a non-zero FRAG field.
var ErrUDPFragmentNoSupported = errors.New("UDP fragmentation is not supported")

var udpPacketBufferPool = sync.Pool{
	New: func() any {
		buf := make([]byte, maxUDPPacketSize+maxUDPHeaderSize)
		return &buf
	},
}

var smallUDPPacketBufferPool = sync.Pool{
	New: func() any {
		buf := make([]byte, smallUDPPacketSize)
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

func getQueuedUDPBuffer(n int) (*[]byte, bool) {
	if n <= smallUDPPacketSize {
		return smallUDPPacketBufferPool.Get().(*[]byte), true
	}
	return getUDPPacketBuffer(), false
}

func putQueuedUDPBuffer(p *[]byte, small bool) {
	if p == nil {
		return
	}
	if small {
		if cap(*p) < smallUDPPacketSize {
			return
		}
		*p = (*p)[:smallUDPPacketSize]
		smallUDPPacketBufferPool.Put(p)
		return
	}
	putUDPPacketBuffer(p)
}

func nextReadErrorDelay(delay time.Duration) time.Duration {
	if delay == 0 {
		return 5 * time.Millisecond
	}
	return min(delay*2, 100*time.Millisecond)
}

/*********************************************************
    SOCKS5 UDP Request / Response Header (RFC 1928 §7):
    +----+------+------+----------+----------+----------+
    |RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
    +----+------+------+----------+----------+----------+
    | 2  |  1   |  1   | Variable |    2     | Variable |
    +----+------+------+----------+----------+----------+
**********************************************************/

// parseUDPPacketInto parses a SOCKS5 UDP datagram header into dest (using ipBuf
// as the backing array for IPv4/IPv6 addresses) and returns the payload slice.
func parseUDPPacketInto(packet []byte, dest *AddrSpec, ipBuf *[16]byte) ([]byte, error) {
	if len(packet) < 4 {
		return nil, fmt.Errorf("short UDP packet header: %d bytes", len(packet))
	}
	if packet[0] != 0x00 || packet[1] != 0x00 {
		return nil, fmt.Errorf("invalid SOCKS5 UDP reserved bytes: %x%x", packet[0], packet[1])
	}
	if packet[2] != 0x00 {
		return nil, ErrUDPFragmentNoSupported
	}

	pos := 4

	switch packet[3] {
	case AddressIPv4:
		if len(packet) < pos+4+2 {
			return nil, fmt.Errorf("short UDP IPv4 header: %d bytes", len(packet))
		}
		copy(ipBuf[:4], packet[pos:pos+4])
		dest.IP = ipBuf[:4]
		pos += 4

	case AddressIPv6:
		if len(packet) < pos+16+2 {
			return nil, fmt.Errorf("short UDP IPv6 header: %d bytes", len(packet))
		}
		copy(ipBuf[:16], packet[pos:pos+16])
		dest.IP = ipBuf[:16]
		pos += 16

	case AddressDomainName:
		if len(packet) < pos+1 {
			return nil, fmt.Errorf("short UDP domain header: %d bytes", len(packet))
		}
		addrLen := int(packet[pos])
		pos++
		if addrLen == 0 {
			return nil, errors.New("empty UDP domain name")
		}
		if len(packet) < pos+addrLen+2 {
			return nil, fmt.Errorf("short UDP domain address: %d bytes", len(packet))
		}
		dest.FQDN = string(packet[pos : pos+addrLen])
		pos += addrLen

	default:
		return nil, errUnrecognizedAddrType
	}

	dest.Port = int(binary.BigEndian.Uint16(packet[pos : pos+2]))
	pos += 2
	if dest.Port == 0 {
		return nil, errors.New("invalid UDP destination port: 0")
	}

	return packet[pos:], nil
}

func parseUDPPacket(packet []byte) (*AddrSpec, []byte, error) {
	var a struct {
		dest AddrSpec
		ip   [16]byte
	}
	payload, err := parseUDPPacketInto(packet, &a.dest, &a.ip)
	if err != nil {
		return nil, nil, err
	}
	return &a.dest, payload, nil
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

func normalizeAddrPort(ap netip.AddrPort) netip.AddrPort {
	if !ap.IsValid() {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// udpTargetEntry is an intrusive LRU list node representing an allowed remote
// UDP target in a udpSession.
type udpTargetEntry struct {
	key      netip.AddrPort
	lastSeen time.Time
	prev     *udpTargetEntry
	next     *udpTargetEntry
}

// parsedUDPReq combines Request, DestAddr, and IP backing array into one heap
// allocation per relayed client UDP datagram.
type parsedUDPReq struct {
	req  Request
	dest AddrSpec
	ip   [16]byte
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
	replyFn    func(data []byte, dst netip.AddrPort) error

	// boundClient holds the bound client (IP, port) once established, allowing
	// lock-free verification on every subsequent packet.
	boundClient atomic.Pointer[netip.AddrPort]
	closed      atomic.Bool

	mu         sync.Mutex
	outbound4  *net.UDPConn
	outbound6  *net.UDPConn
	targets    map[netip.AddrPort]*udpTargetEntry
	targetHead *udpTargetEntry
	targetTail *udpTargetEntry

	inCh        chan sharedUDPPacket
	queuedBytes atomic.Int64
	done        chan struct{}
	wg          sync.WaitGroup
}

func newUDPSession(
	s *Server,
	parentCtx context.Context,
	req *Request,
	clientIP netip.Addr,
	expectedClientPort uint16,
	replyFn func(data []byte, dst netip.AddrPort) error,
) *udpSession {
	ctx, cancel := context.WithCancel(parentCtx)
	u := &udpSession{
		server:     s,
		ctx:        ctx,
		cancel:     cancel,
		authCtx:    req.AuthContext,
		remoteAddr: req.RemoteAddr,
		clientIP:   clientIP,
		replyFn:    replyFn,
		targets:    make(map[netip.AddrPort]*udpTargetEntry),
		done:       make(chan struct{}),
	}
	if expectedClientPort != 0 {
		ap := netip.AddrPortFrom(clientIP, expectedClientPort)
		u.boundClient.Store(&ap)
	}
	return u
}

func (u *udpSession) isClosed() bool {
	return u.closed.Load()
}

func (u *udpSession) Close() {
	u.mu.Lock()
	if u.closed.Load() {
		u.mu.Unlock()
		return
	}
	u.closed.Store(true)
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

func (u *udpSession) matchAndBindClient(src netip.AddrPort) bool {
	src = normalizeAddrPort(src)
	if !src.IsValid() || src.Port() == 0 {
		return false
	}

	// Fast path: once bound, verify client address lock-free.
	if bound := u.boundClient.Load(); bound != nil {
		return *bound == src && !u.closed.Load()
	}

	if src.Addr() != u.clientIP {
		return false
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed.Load() {
		return false
	}
	if bound := u.boundClient.Load(); bound != nil {
		return *bound == src
	}
	ap := src
	u.boundClient.Store(&ap)
	return true
}

func (u *udpSession) handleClientPacket(packet []byte, src netip.AddrPort) {
	if !u.matchAndBindClient(src) {
		return
	}

	p := &parsedUDPReq{}
	payload, err := parseUDPPacketInto(packet, &p.dest, &p.ip)
	if err != nil {
		u.server.logf("udp socks: Failed to parse UDP packet header: %v", err)
		return
	}
	target := &p.dest

	ctx := u.ctx
	if target.FQDN != "" {
		resolveCtx, cancel := u.server.withDialTimeout(ctx)
		defer cancel()
		_ctx, ip, resolveErr := u.server.resolver().Resolve(resolveCtx, target.FQDN)
		if resolveErr != nil {
			u.server.logf("udp socks: Failed to resolve destination %q: %v", target.FQDN, resolveErr)
			return
		}
		if _ctx != nil {
			ctx = _ctx
		}
		target.IP = ip
	}

	p.req = Request{
		Version:      socks5Version,
		Command:      CommandAssociate,
		AuthContext:  u.authCtx,
		RemoteAddr:   u.remoteAddr,
		DestAddr:     target,
		realDestAddr: target,
	}
	udpReq := &p.req

	var rewritten *AddrSpec
	if u.server.config != nil && u.server.config.Rewriter != nil {
		var _ctx context.Context
		_ctx, rewritten = u.server.config.Rewriter.Rewrite(ctx, udpReq)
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
	if rewritten != nil && len(realDest.IP) == 0 && realDest.FQDN != "" {
		resolveCtx, cancel := u.server.withDialTimeout(ctx)
		defer cancel()
		_ctx, ip, resolveErr := u.server.resolver().Resolve(resolveCtx, realDest.FQDN)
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

	if _, allowed := u.server.rules().Allow(ctx, udpReq); !allowed {
		u.server.logf("udp socks: UDP packet to %v blocked by rules", realDest)
		return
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

func (u *udpSession) pushTargetFrontLocked(e *udpTargetEntry) {
	e.prev = nil
	e.next = u.targetHead
	if u.targetHead != nil {
		u.targetHead.prev = e
	} else {
		u.targetTail = e
	}
	u.targetHead = e
}

func (u *udpSession) unlinkTargetLocked(e *udpTargetEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		u.targetHead = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		u.targetTail = e.prev
	}
	e.prev = nil
	e.next = nil
}

func (u *udpSession) moveTargetToFrontLocked(e *udpTargetEntry) {
	if u.targetHead == e {
		return
	}
	u.unlinkTargetLocked(e)
	u.pushTargetFrontLocked(e)
}

func (u *udpSession) touchOrInsertTargetLocked(target netip.AddrPort, now time.Time) {
	if e, exists := u.targets[target]; exists {
		e.lastSeen = now
		u.moveTargetToFrontLocked(e)
		return
	}

	if len(u.targets) >= maxUDPTargetsPerSession {
		// Evict expired entries from the tail (oldest first). Because every
		// update moves its entry to the head under u.mu, the list is ordered
		// monotonically from newest (head) to oldest (tail).
		if timeout := u.server.udpTimeout(); timeout > 0 {
			for u.targetTail != nil && now.Sub(u.targetTail.lastSeen) > timeout {
				expired := u.targetTail
				u.unlinkTargetLocked(expired)
				delete(u.targets, expired.key)
			}
		}
		if len(u.targets) >= maxUDPTargetsPerSession && u.targetTail != nil {
			// Evict and reuse the least-recently-used entry in O(1) with zero allocs.
			evicted := u.targetTail
			u.unlinkTargetLocked(evicted)
			delete(u.targets, evicted.key)
			evicted.key = target
			evicted.lastSeen = now
			u.pushTargetFrontLocked(evicted)
			u.targets[target] = evicted
			return
		}
	}

	e := &udpTargetEntry{
		key:      target,
		lastSeen: now,
	}
	u.pushTargetFrontLocked(e)
	u.targets[target] = e
}

func (u *udpSession) getOrCreateOutbound(target netip.AddrPort) (*net.UDPConn, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	if u.closed.Load() {
		return nil, nil
	}

	u.touchOrInsertTargetLocked(target, time.Now())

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

func (u *udpSession) readOutbound(outbound *net.UDPConn) {
	defer u.wg.Done()

	bufPtr := getUDPPacketBuffer()
	defer putUDPPacketBuffer(bufPtr)
	buf := *bufPtr

	var errDelay time.Duration
	for {
		n, remote, err := outbound.ReadFromUDPAddrPort(buf[maxUDPHeaderSize:])
		if err != nil {
			if u.isClosed() || errors.Is(err, net.ErrClosed) {
				return
			}
			u.server.logf("udp socks: Failed to read UDP response: %v", err)
			errDelay = nextReadErrorDelay(errDelay)
			timer := time.NewTimer(errDelay)
			select {
			case <-u.done:
				timer.Stop()
				return
			case <-timer.C:
			}
			continue
		}
		errDelay = 0

		remote = normalizeAddrPort(remote)
		clientAddrPtr := u.boundClient.Load()
		if clientAddrPtr == nil || u.isClosed() {
			return
		}
		clientAddr := *clientAddrPtr

		u.mu.Lock()
		if u.closed.Load() {
			u.mu.Unlock()
			return
		}
		entry, known := u.targets[remote]
		if !known {
			u.mu.Unlock()
			continue
		}
		now := time.Now()
		if timeout := u.server.udpTimeout(); timeout > 0 && now.Sub(entry.lastSeen) > timeout {
			u.unlinkTargetLocked(entry)
			delete(u.targets, remote)
			u.mu.Unlock()
			continue
		}
		entry.lastSeen = now
		u.moveTargetToFrontLocked(entry)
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
	buf   *[]byte
	small bool
	n     int
	src   netip.AddrPort
}

// sharedUDPRelay multiplexes authenticated UDP ASSOCIATE sessions onto a single
// configured BindPort while dropping all unauthenticated packets.
type sharedUDPRelay struct {
	server   *Server
	conn     *net.UDPConn
	port     int
	ipv4Only bool

	// key is the relay's entry in Server.udpRelays. refs counts its holders
	// (a running Serve and each active association); both are guarded by
	// Server.sharedUDPMu, and the relay is stopped when refs drops to zero.
	key  string
	refs int

	mu      sync.RWMutex
	bound   map[netip.AddrPort]*udpSession
	unbound map[netip.Addr][]*udpSession
	wg      sync.WaitGroup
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
	localAddr := c.LocalAddr().(*net.UDPAddr)
	relay := &sharedUDPRelay{
		server:   s,
		conn:     c,
		port:     localAddr.Port,
		ipv4Only: len(listenIP) > 0 && listenIP.To4() != nil,
		bound:    make(map[netip.AddrPort]*udpSession),
		unbound:  make(map[netip.Addr][]*udpSession),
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
// relay (opened by Serve on 0.0.0.0/::) serves every compatible address. Relays
// are reference counted across Serve and associations, so an association keeps
// working after Serve returns, and a relay opened for direct ServeConn use is
// closed once its last association ends. The returned release func must be
// called exactly once the holder is done; extra calls are ignored.
func (s *Server) acquireSharedUDP(listenIP net.IP, zone string) (*sharedUDPRelay, func(), error) {
	s.sharedUDPMu.Lock()
	defer s.sharedUDPMu.Unlock()

	key := relayKey(listenIP, zone)
	isIPv4 := len(listenIP) > 0 && listenIP.To4() != nil

	relay := s.udpRelays[key]
	if relay != nil && relay.ipv4Only && !isIPv4 {
		relay = nil
	}
	if relay == nil {
		if wild := s.udpRelays[""]; wild != nil && (!wild.ipv4Only || isIPv4) {
			relay = wild
		}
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
						session.queuedBytes.Add(-int64(pkt.n))
						putQueuedUDPBuffer(pkt.buf, pkt.small)
					default:
						return
					}
				}
			case pkt := <-session.inCh:
				session.queuedBytes.Add(-int64(pkt.n))
				session.handleClientPacket((*pkt.buf)[:pkt.n], pkt.src)
				putQueuedUDPBuffer(pkt.buf, pkt.small)
			}
		}
	}()

	r.mu.Lock()
	if ap := session.boundClient.Load(); ap != nil {
		if existing, exists := r.bound[*ap]; !exists || existing.closed.Load() {
			r.bound[*ap] = session
		}
	} else {
		r.unbound[session.clientIP] = append(r.unbound[session.clientIP], session)
	}
	r.mu.Unlock()
}

func (r *sharedUDPRelay) unregister(session *udpSession) {
	r.mu.Lock()
	if ap := session.boundClient.Load(); ap != nil {
		if r.bound[*ap] == session {
			delete(r.bound, *ap)
		}
	}
	if list := r.unbound[session.clientIP]; len(list) > 0 {
		for i, s := range list {
			if s == session {
				list = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(list) == 0 {
			delete(r.unbound, session.clientIP)
		} else {
			r.unbound[session.clientIP] = list
		}
	}
	r.mu.Unlock()
}

func (r *sharedUDPRelay) findSession(src netip.AddrPort) *udpSession {
	src = normalizeAddrPort(src)
	if !src.IsValid() || src.Port() == 0 {
		return nil
	}

	// O(1) lock-free-per-session fast path for bound sessions.
	r.mu.RLock()
	if s := r.bound[src]; s != nil && !s.closed.Load() {
		r.mu.RUnlock()
		return s
	}
	hasUnbound := len(r.unbound[src.Addr()]) > 0
	r.mu.RUnlock()

	if !hasUnbound {
		return nil
	}

	// Slow path: claim the first open unbound session for src.Addr() and
	// promote it into r.bound atomically under r.mu.
	r.mu.Lock()
	defer r.mu.Unlock()

	if s := r.bound[src]; s != nil && !s.closed.Load() {
		return s
	}

	list := r.unbound[src.Addr()]
	for len(list) > 0 {
		s := list[0]
		list = list[1:]
		if s.closed.Load() {
			continue
		}
		if s.matchAndBindClient(src) {
			if len(list) == 0 {
				delete(r.unbound, src.Addr())
			} else {
				r.unbound[src.Addr()] = list
			}
			r.bound[src] = s
			return s
		}
	}
	if len(list) == 0 {
		delete(r.unbound, src.Addr())
	} else {
		r.unbound[src.Addr()] = list
	}
	return nil
}

func (r *sharedUDPRelay) serve() {
	defer r.wg.Done()

	readBuf := make([]byte, maxUDPPacketSize)
	var errDelay time.Duration

	for {
		n, src, err := r.conn.ReadFromUDPAddrPort(readBuf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			r.server.logf("udp socks: Failed to accept UDP traffic: %v", err)
			errDelay = nextReadErrorDelay(errDelay)
			time.Sleep(errDelay)
			continue
		}
		errDelay = 0

		src = normalizeAddrPort(src)
		session := r.findSession(src)
		if session == nil {
			// Drop unauthenticated or unmatched UDP packets with zero allocations.
			continue
		}

		// Do not copy or allocate a queued buffer if the session is already closing
		// or has exceeded its queued byte budget (allowing at least one packet when empty).
		select {
		case <-session.done:
			continue
		default:
		}
		if cur := session.queuedBytes.Load(); cur > 0 && cur+int64(n) > sharedUDPSessionQueueBytes {
			continue
		}

		bufPtr, small := getQueuedUDPBuffer(n)
		copy((*bufPtr)[:n], readBuf[:n])

		pkt := sharedUDPPacket{
			buf:   bufPtr,
			small: small,
			n:     n,
			src:   src,
		}
		session.queuedBytes.Add(int64(n))
		select {
		case session.inCh <- pkt:
		case <-session.done:
			session.queuedBytes.Add(-int64(n))
			putQueuedUDPBuffer(bufPtr, small)
		default:
			session.queuedBytes.Add(-int64(n))
			putQueuedUDPBuffer(bufPtr, small)
		}
	}
}

// handleAssociate handles a SOCKS5 UDP ASSOCIATE command (RFC 1928 §4 & §7).
func (s *Server) handleAssociate(ctx context.Context, conn net.Conn, req *Request) error {
	// Mark as initial handshake so rules like DenyPrivateIPs do not reject 0.0.0.0:0.
	req.associateHandshake = true

	_ctx, ok := s.rules().Allow(ctx, req)
	if !ok {
		if err := s.sendReply(conn, ReplyRuleFailure, nil); err != nil {
			return fmt.Errorf("failed to send reply: %w", err)
		}
		return fmt.Errorf("associate to %v blocked by rules", req.DestAddr)
	}
	if _ctx != nil {
		ctx = _ctx
	}

	// Determine the authenticated client IP (and IPv6 zone, if any) from the TCP control connection.
	var clientRawIP net.IP
	var clientZone string
	if req.RemoteAddr != nil && len(req.RemoteAddr.IP) > 0 {
		clientRawIP = req.RemoteAddr.IP
		clientZone = addrZoneFromNetAddr(conn.RemoteAddr())
	} else {
		clientRawIP = addrIPFromNetAddr(conn.RemoteAddr())
		clientZone = addrZoneFromNetAddr(conn.RemoteAddr())
	}
	clientIP, ok := netipFromNetIP(clientRawIP)
	if !ok || clientIP.IsUnspecified() {
		if err := s.sendReply(conn, ReplyServerFailure, nil); err != nil {
			return fmt.Errorf("failed to send reply: %w", err)
		}
		return errors.New("cannot determine client IP for UDP association")
	}
	if clientZone != "" && clientIP.Is6() {
		clientIP = clientIP.WithZone(clientZone)
	}

	// Only honor client-supplied port if DestAddr is unspecified or matches client's TCP IP.
	var expectedClientPort uint16
	if req.DestAddr != nil && req.DestAddr.Port > 0 && req.DestAddr.Port <= 65535 {
		if len(req.DestAddr.IP) == 0 && req.DestAddr.FQDN != "" {
			resolveCtx, cancel := s.withDialTimeout(ctx)
			_, addr, resolveErr := s.resolver().Resolve(resolveCtx, req.DestAddr.FQDN)
			cancel()
			if resolveErr == nil && len(addr) > 0 {
				req.DestAddr.IP = addr
			}
		}
		if len(req.DestAddr.IP) == 0 && req.DestAddr.FQDN == "" {
			expectedClientPort = uint16(req.DestAddr.Port)
		} else if len(req.DestAddr.IP) > 0 && req.DestAddr.IP.IsUnspecified() {
			expectedClientPort = uint16(req.DestAddr.Port)
		} else if destIP, valid := netipFromNetIP(req.DestAddr.IP); valid && destIP == clientIP.WithZone("") {
			expectedClientPort = uint16(req.DestAddr.Port)
		}
	}

	// Compute reply IP without mutating s.config.
	localIP := addrIPFromNetAddr(conn.LocalAddr())
	var bindIP net.IP
	var bindPort int
	if s.config != nil {
		bindIP = s.config.BindIP
		bindPort = s.config.BindPort
	}
	var replyIP net.IP
	switch {
	case len(bindIP) > 0 && !bindIP.IsUnspecified():
		replyIP = bindIP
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
		if len(bindIP) > 0 && !bindIP.IsUnspecified() {
			listenIP = bindIP
		} else {
			listenIP = net.IPv4(127, 0, 0, 1)
		}
	}

	// With a fixed BindPort, multiplex this authenticated session onto the
	// reference-counted shared relay (opened by Serve, or here on first use).
	if bindPort > 0 {
		relay, release, err := s.acquireSharedUDP(listenIP, listenZone)
		if err != nil {
			if replyErr := s.sendReply(conn, ReplyServerFailure, nil); replyErr != nil {
				return fmt.Errorf("failed to send reply: %w", replyErr)
			}
			return fmt.Errorf("failed to bind shared UDP relay on %s: %w", net.JoinHostPort(listenIP.String(), strconv.Itoa(bindPort)), err)
		}
		defer release()

		session := newUDPSession(s, ctx, req, clientIP, expectedClientPort, func(data []byte, dst netip.AddrPort) error {
			_, err := relay.conn.WriteToUDPAddrPort(data, dst)
			return err
		})
		relay.register(session)
		defer func() {
			relay.unregister(session)
			session.Close()
		}()

		bindAddr := AddrSpec{IP: replyIP, Port: relay.port}
		if err := s.sendReply(conn, ReplySucceeded, &bindAddr); err != nil {
			return fmt.Errorf("failed to send reply: %w", err)
		}

		if len(req.buffered) > 0 {
			return nil
		}
		waitControlConnClose(req.bufConn, conn)
		return nil
	}

	// Dedicated per-association ephemeral UDP relay socket (RFC 1928 standard, BindPort == 0).
	clientConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: listenIP, Zone: listenZone})
	if err != nil {
		if replyErr := s.sendReply(conn, ReplyServerFailure, nil); replyErr != nil {
			return fmt.Errorf("failed to send reply: %w", replyErr)
		}
		return fmt.Errorf("failed to bind UDP relay socket on %s: %w", listenIP, err)
	}

	actualPort := clientConn.LocalAddr().(*net.UDPAddr).Port
	session := newUDPSession(s, ctx, req, clientIP, expectedClientPort, func(data []byte, dst netip.AddrPort) error {
		_, err := clientConn.WriteToUDPAddrPort(data, dst)
		return err
	})

	var readerWG sync.WaitGroup
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		bufPtr := getUDPPacketBuffer()
		defer putUDPPacketBuffer(bufPtr)
		buf := *bufPtr

		var errDelay time.Duration
		for {
			n, src, readErr := clientConn.ReadFromUDPAddrPort(buf[:maxUDPPacketSize])
			if readErr != nil {
				if session.isClosed() || errors.Is(readErr, net.ErrClosed) {
					return
				}
				s.logf("udp socks: Failed to read client UDP packet: %v", readErr)
				errDelay = nextReadErrorDelay(errDelay)
				timer := time.NewTimer(errDelay)
				select {
				case <-session.ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				continue
			}
			errDelay = 0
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
	if err := s.sendReply(conn, ReplySucceeded, &bindAddr); err != nil {
		return fmt.Errorf("failed to send reply: %w", err)
	}

	if len(req.buffered) > 0 {
		return nil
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
