package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
)

/******************************************************
    Requests of client:

    +----+-----+-------+------+----------+----------+
    |VER | CMD |  RSV  | ATYP | DST.ADDR | DST.PORT |
    +----+-----+-------+------+----------+----------+
    | 1  |  1  | X'00' |  1   | Variable |    2     |
    +----+-----+-------+------+----------+----------+
*******************************************************/

// CMD declaration
const (
	// CommandConnect CMD CONNECT X'01'
	CommandConnect = uint8(1)
	// CommandBind CMD BIND X'02'. The BIND request is used in protocols
	// which require the client to accept connections from the server.
	CommandBind = uint8(2)
	// CommandAssociate CMD UDP ASSOCIATE X'03'. The UDP ASSOCIATE request
	// is used to establish an association within the UDP relay process to
	// handle UDP datagrams.
	CommandAssociate = uint8(3)
)

// ATYP address type of following address declaration
const (
	// AddressIPv4 IP V4 address: X'01'
	AddressIPv4 = uint8(1)
	// AddressDomainName DOMAINNAME: X'03'
	AddressDomainName = uint8(3)
	// AddressIPv6 IP V6 address: X'04'
	AddressIPv6 = uint8(4)
)

/******************************************************
    Response of server:

    +----+-----+-------+------+----------+----------+
    |VER | REP |  RSV  | ATYP | BND.ADDR | BND.PORT |
    +----+-----+-------+------+----------+----------+
    | 1  |  1  | X'00' |  1   | Variable |    2     |
    +----+-----+-------+------+----------+----------+
*******************************************************/

// REP field declaration
const (
	// ReplySucceeded X'00' succeeded
	ReplySucceeded uint8 = iota
	// ReplyServerFailure X'01' general SOCKS server failure
	ReplyServerFailure
	// ReplyRuleFailure X'02' connection not allowed by ruleset
	ReplyRuleFailure
	// ReplyNetworkUnreachable X'03' Network unreachable
	ReplyNetworkUnreachable
	// ReplyHostUnreachable X'04' Host unreachable
	ReplyHostUnreachable
	// ReplyConnectionRefused X'05' Connection refused
	ReplyConnectionRefused
	// ReplyTTLExpired X'06' TTL expired
	ReplyTTLExpired
	// ReplyCommandNotSupported X'07' Command not supported
	ReplyCommandNotSupported
	// ReplyAddrTypeNotSupported X'08' Address type not supported
	ReplyAddrTypeNotSupported
)

var errUnrecognizedAddrType = errors.New("unrecognized address type")

// zeroBindAddr is used for TCP CONNECT replies so internal proxy server IPs are not exposed.
var zeroBindAddr = AddrSpec{IP: net.IPv4zero, Port: 0}

// AddressRewriter is used to rewrite a destination transparently.
type AddressRewriter interface {
	Rewrite(ctx context.Context, request *Request) (context.Context, *AddrSpec)
}

// AddrSpec represents a target address specified as IPv4, IPv6, or an FQDN.
type AddrSpec struct {
	FQDN string
	IP   net.IP
	Port int
}

func sanitizeLogString(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return strconv.Quote(s)
		}
	}
	return s
}

func (a *AddrSpec) String() string {
	if a == nil {
		return "<nil>"
	}
	if a.FQDN != "" {
		return fmt.Sprintf("%s (%s):%d", sanitizeLogString(a.FQDN), a.IP, a.Port)
	}
	return fmt.Sprintf("%s:%d", a.IP, a.Port)
}

// Address returns a string suitable to dial; prefers returning an IP-based
// address and falls back to FQDN.
func (a AddrSpec) Address() string {
	if len(a.IP) != 0 {
		return net.JoinHostPort(a.IP.String(), strconv.Itoa(a.Port))
	}
	return net.JoinHostPort(a.FQDN, strconv.Itoa(a.Port))
}

// A Request represents a SOCKS5 request received by a server.
type Request struct {
	// Protocol version
	Version uint8
	// Requested command
	Command uint8
	// AuthContext provided during negotiation
	AuthContext *AuthContext
	// AddrSpec of the client that sent the request
	RemoteAddr *AddrSpec
	// AddrSpec of the desired destination
	DestAddr *AddrSpec
	// AddrSpec of the actual destination (might be affected by rewrite)
	realDestAddr *AddrSpec
	bufConn      io.Reader
	// buffered holds any pipelined bytes drained from the handshake bufio.Reader
	// so the raw net.Conn can be proxied directly with zero-copy splice(2).
	buffered []byte
	// associateHandshake distinguishes the initial UDP ASSOCIATE TCP control
	// request from per-datagram UDP target authorization requests.
	associateHandshake bool
}

// RealDestAddr returns the effective destination address after any AddressRewriter
// has been applied, falling back to DestAddr if no rewrite occurred.
func (r *Request) RealDestAddr() *AddrSpec {
	if r == nil {
		return nil
	}
	if r.realDestAddr != nil {
		return r.realDestAddr
	}
	return r.DestAddr
}

// IsAssociateHandshake reports whether r is the initial UDP ASSOCIATE request
// received on the TCP control connection, as opposed to a per-datagram UDP
// target authorization request. For the handshake, DestAddr carries the
// client's own expected source address (often 0.0.0.0:0), not a remote target,
// so custom RuleSets can use this to skip destination checks.
func (r *Request) IsAssociateHandshake() bool {
	return r != nil && r.Command == CommandAssociate && r.associateHandshake
}

// requestAlloc groups Request, its DestAddr, and an inline IP backing array
// into a single heap allocation per parsed SOCKS5 request.
type requestAlloc struct {
	req  Request
	dest AddrSpec
	ip   [16]byte
}

// NewRequest parses a new SOCKS5 Request from the reader.
func NewRequest(bufConn io.Reader) (*Request, error) {
	scratch := getHandshakeScratch()
	defer putHandshakeScratch(scratch)

	// Read the version, command, reserved, and address-type bytes together (4 bytes)
	header := scratch[:4]
	if _, err := io.ReadFull(bufConn, header); err != nil {
		return nil, fmt.Errorf("failed to get command version: %w", err)
	}

	// Ensure we are compatible
	if header[0] != socks5Version {
		return nil, fmt.Errorf("unsupported command version: %d", header[0])
	}

	// RFC 1928 Section 4: RSV MUST be X'00'
	if header[2] != 0x00 {
		return nil, fmt.Errorf("invalid reserved byte: %d", header[2])
	}

	cmd := header[1]
	addrType := header[3]

	alloc := &requestAlloc{}
	if err := readAddrSpecBody(bufConn, addrType, scratch, &alloc.dest, &alloc.ip); err != nil {
		return nil, err
	}

	alloc.req = Request{
		Version:  socks5Version,
		Command:  cmd,
		DestAddr: &alloc.dest,
		bufConn:  bufConn,
	}

	return &alloc.req, nil
}

// handleRequest processes an authenticated SOCKS5 request.
func (s *Server) handleRequest(req *Request, conn net.Conn) error {
	// Reject unsupported commands before performing any DNS resolution.
	switch req.Command {
	case CommandConnect, CommandBind, CommandAssociate:
	default:
		if err := s.sendReply(conn, ReplyCommandNotSupported, nil); err != nil {
			return fmt.Errorf("failed to send reply: %w", err)
		}
		return fmt.Errorf("unsupported command: %d", req.Command)
	}

	if req.DestAddr == nil {
		if err := s.sendReply(conn, ReplyServerFailure, nil); err != nil {
			return fmt.Errorf("failed to send reply: %w", err)
		}
		return errors.New("missing destination address")
	}

	ctx := context.Background()

	// Resolve the destination FQDN only for CONNECT here.
	// BIND is currently unsupported and UDP ASSOCIATE defers any FQDN
	// resolution until after Rules.Allow succeeds, avoiding DNS oracles for
	// unsupported or disallowed commands.
	dest := req.DestAddr
	if req.Command == CommandConnect && dest.FQDN != "" {
		resolveCtx, cancel := s.withDialTimeout(ctx)
		_ctx, addr, err := s.resolver().Resolve(resolveCtx, dest.FQDN)
		cancel()
		if err != nil {
			if replyErr := s.sendReply(conn, ReplyHostUnreachable, nil); replyErr != nil {
				return fmt.Errorf("failed to send reply: %w", replyErr)
			}
			return fmt.Errorf("failed to resolve destination %q: %w", dest.FQDN, err)
		}
		if _ctx != nil {
			// Preserve any values attached by a custom Resolver without carrying
			// forward the cancelled resolveCtx deadline.
			ctx = context.WithoutCancel(_ctx)
		}
		dest.IP = addr
	}

	// Mark the UDP ASSOCIATE control request before rewriting so a Rewriter
	// (like a RuleSet) can tell it apart from per-datagram requests.
	if req.Command == CommandAssociate {
		req.associateHandshake = true
	}

	// Apply any address rewrites
	req.realDestAddr = req.DestAddr
	var rewritten *AddrSpec
	if s.config != nil && s.config.Rewriter != nil {
		var _ctx context.Context
		_ctx, rewritten = s.config.Rewriter.Rewrite(ctx, req)
		if _ctx != nil {
			ctx = _ctx
		}
		if rewritten != nil {
			req.realDestAddr = rewritten
		}
	}

	// Resolve an FQDN-only rewritten CONNECT destination with the configured
	// Resolver before evaluating Rules, so RuleSets see the IP actually dialed
	// and Config.Resolver is never bypassed.
	if req.Command == CommandConnect && rewritten != nil && len(rewritten.IP) == 0 && rewritten.FQDN != "" {
		resolveCtx, cancel := s.withDialTimeout(ctx)
		_ctx, addr, err := s.resolver().Resolve(resolveCtx, rewritten.FQDN)
		cancel()
		if err != nil {
			if replyErr := s.sendReply(conn, ReplyHostUnreachable, nil); replyErr != nil {
				return fmt.Errorf("failed to send reply: %w", replyErr)
			}
			return fmt.Errorf("failed to resolve rewritten destination %q: %w", rewritten.FQDN, err)
		}
		if _ctx != nil {
			ctx = context.WithoutCancel(_ctx)
		}
		resolved := *rewritten
		resolved.IP = addr
		req.realDestAddr = &resolved
	}

	// Switch on the command
	switch req.Command {
	case CommandConnect:
		return s.handleConnect(ctx, conn, req)
	case CommandBind:
		return s.handleBind(ctx, conn, req)
	case CommandAssociate:
		return s.handleAssociate(ctx, conn, req)
	default:
		if err := s.sendReply(conn, ReplyCommandNotSupported, nil); err != nil {
			return fmt.Errorf("failed to send reply: %w", err)
		}
		return fmt.Errorf("unsupported command: %d", req.Command)
	}
}

// handleConnect handles a CONNECT command.
func (s *Server) handleConnect(ctx context.Context, conn net.Conn, req *Request) error {
	// Check if this is allowed
	_ctx, ok := s.rules().Allow(ctx, req)
	if !ok {
		if err := s.sendReply(conn, ReplyRuleFailure, nil); err != nil {
			return fmt.Errorf("failed to send reply: %w", err)
		}
		return fmt.Errorf("connect to %v blocked by rules", req.DestAddr)
	}
	if _ctx != nil {
		ctx = _ctx
	}

	realDest := req.RealDestAddr()
	if realDest == nil || realDest.Port <= 0 || realDest.Port > 65535 {
		if err := s.sendReply(conn, ReplyHostUnreachable, nil); err != nil {
			return fmt.Errorf("failed to send reply: %w", err)
		}
		return fmt.Errorf("invalid destination address: %v", realDest)
	}

	// Attempt to connect with timeout
	dialCtx, cancel := s.withDialTimeout(ctx)
	var dial func(ctx context.Context, network, addr string) (net.Conn, error)
	if s.config != nil && s.config.Dial != nil {
		dial = s.config.Dial
	} else {
		dial = s.defaultDialer.DialContext
	}
	target, err := dial(dialCtx, "tcp", realDest.Address())
	cancel()
	if err != nil {
		resp := dialErrorToReply(err)
		if replyErr := s.sendReply(conn, resp, nil); replyErr != nil {
			return fmt.Errorf("failed to send reply: %w", replyErr)
		}
		return fmt.Errorf("connect to %v failed: %w", req.DestAddr, err)
	}
	defer target.Close()

	// Send success
	if err := s.sendReply(conn, ReplySucceeded, &zeroBindAddr); err != nil {
		return fmt.Errorf("failed to send reply: %w", err)
	}

	// Start proxying
	errCh := make(chan error, 2)
	go proxyWithPrefix(target, req.bufConn, req.buffered, errCh)
	go proxy(conn, target, errCh)

	// Wait
	for range 2 {
		e := <-errCh
		if e != nil {
			// Returning from this function closes target (and conn in ServeConn).
			return e
		}
	}
	return nil
}

func dialErrorToReply(err error) uint8 {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return ReplyConnectionRefused
	case errors.Is(err, syscall.ENETUNREACH):
		return ReplyNetworkUnreachable
	case errors.Is(err, syscall.EHOSTUNREACH):
		return ReplyHostUnreachable
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return ReplyTTLExpired
	}

	msg := err.Error()
	switch {
	case strings.Contains(msg, "refused"):
		return ReplyConnectionRefused
	case strings.Contains(msg, "network is unreachable"):
		return ReplyNetworkUnreachable
	default:
		return ReplyHostUnreachable
	}
}

// handleBind handles a BIND command.
func (s *Server) handleBind(ctx context.Context, conn net.Conn, req *Request) error {
	// Check if this is allowed
	_, ok := s.rules().Allow(ctx, req)
	if !ok {
		if err := s.sendReply(conn, ReplyRuleFailure, nil); err != nil {
			return fmt.Errorf("failed to send reply: %w", err)
		}
		return fmt.Errorf("bind to %v blocked by rules", req.DestAddr)
	}

	// TODO: Support bind
	if err := s.sendReply(conn, ReplyCommandNotSupported, nil); err != nil {
		return fmt.Errorf("failed to send reply: %w", err)
	}
	return nil
}

/***********************************
    Requests of client:

    +------+----------+----------+
    | ATYP | DST.ADDR | DST.PORT |
    +------+----------+----------+
    |  1   | Variable |    2     |
    +------+----------+----------+
************************************/

// readAddrSpecBody reads the address and 2-byte big-endian port after ATYP has
// already been read, writing into d and ipBuf using scratch for temporary reads.
func readAddrSpecBody(r io.Reader, addrType uint8, scratch *[516]byte, d *AddrSpec, ipBuf *[16]byte) error {
	switch addrType {
	case AddressIPv4:
		// Read 4-byte IPv4 + 2-byte port in a single call
		if _, err := io.ReadFull(r, scratch[:6]); err != nil {
			return err
		}
		copy(ipBuf[:4], scratch[:4])
		d.IP = ipBuf[:4]
		d.Port = int(binary.BigEndian.Uint16(scratch[4:6]))

	case AddressIPv6:
		// Read 16-byte IPv6 + 2-byte port in a single call
		if _, err := io.ReadFull(r, scratch[:18]); err != nil {
			return err
		}
		copy(ipBuf[:16], scratch[:16])
		d.IP = ipBuf[:16]
		d.Port = int(binary.BigEndian.Uint16(scratch[16:18]))

	case AddressDomainName:
		if _, err := io.ReadFull(r, scratch[:1]); err != nil {
			return err
		}
		addrLen := int(scratch[0])
		if addrLen == 0 {
			return errors.New("empty domain name")
		}
		// Read domain + 2-byte port in a single call
		if _, err := io.ReadFull(r, scratch[:addrLen+2]); err != nil {
			return err
		}
		d.FQDN = string(scratch[:addrLen])
		d.Port = int(binary.BigEndian.Uint16(scratch[addrLen : addrLen+2]))

	default:
		return errUnrecognizedAddrType
	}

	return nil
}

// sendReply sends a SOCKS5 reply message.
func sendReply(w io.Writer, resp uint8, addr *AddrSpec) error {
	if addr != nil && (addr.Port < 0 || addr.Port > 65535) {
		return fmt.Errorf("invalid port: %d", addr.Port)
	}

	scratch := getHandshakeScratch()
	defer putHandshakeScratch(scratch)

	msg := scratch[:]
	msg[0] = socks5Version
	msg[1] = resp
	msg[2] = 0 // Reserved

	var msgLen int
	var addrPort uint16

	switch {
	case addr == nil:
		msg[3] = AddressIPv4
		msg[4], msg[5], msg[6], msg[7] = 0, 0, 0, 0
		addrPort = 0
		msgLen = 10

	case addr.FQDN != "":
		if len(addr.FQDN) > 255 {
			return fmt.Errorf("domain name too long: %d bytes", len(addr.FQDN))
		}
		msg[3] = AddressDomainName
		msg[4] = byte(len(addr.FQDN))
		copy(msg[5:], addr.FQDN)
		addrPort = uint16(addr.Port)
		msgLen = 5 + len(addr.FQDN) + 2

	case addr.IP.To4() != nil:
		msg[3] = AddressIPv4
		copy(msg[4:8], addr.IP.To4())
		addrPort = uint16(addr.Port)
		msgLen = 10

	case addr.IP.To16() != nil:
		msg[3] = AddressIPv6
		copy(msg[4:20], addr.IP.To16())
		addrPort = uint16(addr.Port)
		msgLen = 22

	default:
		return fmt.Errorf("failed to format address: %v", addr)
	}

	binary.BigEndian.PutUint16(msg[msgLen-2:msgLen], addrPort)

	// Send the message
	_, err := w.Write(msg[:msgLen])
	return err
}

type closeWriter interface {
	CloseWrite() error
}

// proxyWithPrefix writes any pre-buffered prefix bytes to dst before copying
// the remaining stream from src to dst, preserving zero-copy splice(2) when
// both dst and src are *net.TCPConn.
func proxyWithPrefix(dst io.Writer, src io.Reader, prefix []byte, errCh chan error) {
	var err error
	if len(prefix) > 0 {
		_, err = dst.Write(prefix)
	}
	if err == nil && src != nil {
		_, err = io.Copy(dst, src)
	}
	if tcpConn, ok := dst.(closeWriter); ok {
		_ = tcpConn.CloseWrite()
	}
	errCh <- err
}

// proxy shuffles data from src to dst and sends any error down errCh.
func proxy(dst io.Writer, src io.Reader, errCh chan error) {
	_, err := io.Copy(dst, src)
	if tcpConn, ok := dst.(closeWriter); ok {
		_ = tcpConn.CloseWrite()
	}
	errCh <- err
}
