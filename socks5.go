package socks5

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	socks5Version = uint8(5)

	// DefaultHandshakeTimeout is the default maximum duration allowed for
	// SOCKS5 version negotiation, authentication, and reading the request header.
	DefaultHandshakeTimeout = 10 * time.Second

	// DefaultDialTimeout is the default maximum duration allowed for
	// resolving and dialing outbound connections.
	DefaultDialTimeout = 30 * time.Second

	// DefaultUDPTimeout is the default idle expiration for UDP association
	// target mappings.
	DefaultUDPTimeout = 60 * time.Second

	// handshakeBufSize is the pooled bufio.Reader buffer size used during the
	// SOCKS5 handshake before handing the raw net.Conn to the proxy loop.
	handshakeBufSize = 1024
)

var bufioReaderPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, handshakeBufSize)
	},
}

func getBufioReader(r io.Reader) *bufio.Reader {
	br := bufioReaderPool.Get().(*bufio.Reader)
	br.Reset(r)
	return br
}

func putBufioReader(br *bufio.Reader) {
	br.Reset(nil)
	bufioReaderPool.Put(br)
}

// ErrorLogger is an error handler interface compatible with the standard library log.Logger.
type ErrorLogger interface {
	Printf(format string, v ...any)
}

// Config is used to setup and configure a Server.
type Config struct {
	// AuthMethods can be provided to implement custom authentication.
	// By default, "auth-less" mode is enabled.
	// For password-based auth use UserPassAuthenticator.
	// When multiple methods are provided, the server selects the first
	// matching method in this slice order.
	AuthMethods []Authenticator

	// If provided, username/password authentication is enabled
	// by appending a UserPassAuthenticator to AuthMethods (if not already present).
	// If not provided and AuthMethods is empty, "auth-less" mode is enabled.
	// Because AuthMethods order wins, combining Credentials with an explicit
	// NoAuthAuthenticator lets clients that offer no-auth skip the password check.
	Credentials CredentialStore

	// Resolver can be provided to do custom name resolution.
	// Defaults to DNSResolver if not provided.
	Resolver NameResolver

	// Rules is provided to enable custom logic around permitting
	// various commands. If not provided, PermitAll is used.
	// Consider wrapping with DenyPrivateIPs in untrusted environments to prevent SSRF.
	Rules RuleSet

	// Rewriter can be used to transparently rewrite addresses.
	// This is invoked before the RuleSet is invoked.
	// Defaults to no rewrite.
	Rewriter AddressRewriter

	// BindIP is the IP address advertised to clients for BIND or UDP ASSOCIATE replies.
	// If empty or unspecified, the local IP of the client's TCP connection is used.
	// It is advertise-only (e.g. a public address in front of NAT): UDP relay
	// sockets listen on the TCP connection's local IP (or the Serve listener's
	// IP for a fixed BindPort under Serve), so BindIP must route to that
	// address. Only when the connection's local IP is unknown does the relay
	// listen on BindIP itself.
	BindIP net.IP

	// BindPort is an optional fixed UDP port for UDP ASSOCIATE.
	// When 0 (recommended), each UDP ASSOCIATE allocates a dedicated ephemeral
	// UDP port bound to the lifetime of its authenticated TCP control connection.
	// When set, associations share one socket. Serve on an IP listener opens it
	// up front on the listener's address (all interfaces for 0.0.0.0/::) and
	// keeps it open until Serve has returned and the last association using it
	// has ended. Otherwise (non-IP listeners, direct ServeConn) one is opened on
	// each connection's local IP on first use and closed as soon as the last
	// association using it ends, so the port is not reserved between
	// associations and bind errors surface per association.
	//
	// In both modes, if the client sends a non-zero DST.PORT in its UDP ASSOCIATE
	// request with an unspecified DST.ADDR or one equal to its TCP source IP,
	// datagrams are only accepted from that source port. Clients behind
	// NAT that cannot know their mapped port should send 0.
	BindPort int

	// Logger can be used to provide a custom log target.
	// Defaults to stdout.
	Logger ErrorLogger

	// Optional function for dialing out. Like net.Dialer.DialContext, the ctx
	// only governs establishing the connection (it is cancelled once Dial
	// returns, and is bounded by DialTimeout); it must not be tied to the
	// lifetime of the returned net.Conn.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)

	// HandshakeTimeout limits how long a client may take to complete SOCKS5
	// negotiation, authentication, and sending the request header.
	// Zero uses DefaultHandshakeTimeout; negative disables the timeout.
	HandshakeTimeout time.Duration

	// DialTimeout limits DNS resolution and outbound connection dialing.
	// Zero uses DefaultDialTimeout; negative disables the timeout.
	DialTimeout time.Duration

	// UDPTimeout limits how long an outbound UDP target mapping remains active
	// without traffic in a UDP association.
	// Zero uses DefaultUDPTimeout; negative disables expiry.
	UDPTimeout time.Duration
}

// Server is responsible for accepting connections and handling
// the details of the SOCKS5 protocol.
type Server struct {
	config        *Config
	authMethods   map[uint8]Authenticator
	defaultDialer net.Dialer

	// udpRelays holds the reference-counted shared relays for a fixed
	// BindPort, keyed by relayKey(listen IP) so connections arriving on
	// different local addresses each get a relay bound where it is advertised.
	sharedUDPMu sync.Mutex
	udpRelays   map[string]*sharedUDPRelay
}

// New creates a new Server and validates its configuration.
// The provided Config is shallow-copied so subsequent mutations do not race with the Server.
func New(conf *Config) (*Server, error) {
	var c Config
	if conf != nil {
		c = *conf
	}

	if c.BindPort < 0 || c.BindPort > 65535 {
		return nil, fmt.Errorf("invalid BindPort: %d", c.BindPort)
	}

	if len(c.BindIP) > 0 {
		if c.BindIP.To4() == nil && c.BindIP.To16() == nil {
			return nil, fmt.Errorf("invalid BindIP: %v", c.BindIP)
		}
		c.BindIP = append(net.IP(nil), c.BindIP...)
	}

	// Copy AuthMethods slice to avoid mutating caller's slice
	if len(c.AuthMethods) > 0 {
		methods := make([]Authenticator, len(c.AuthMethods))
		copy(methods, c.AuthMethods)
		c.AuthMethods = methods
	}

	// Ensure we have at least one authentication method enabled
	if len(c.AuthMethods) == 0 {
		if c.Credentials != nil {
			c.AuthMethods = []Authenticator{&UserPassAuthenticator{Credentials: c.Credentials}}
		} else {
			c.AuthMethods = []Authenticator{&NoAuthAuthenticator{}}
		}
	} else if c.Credentials != nil {
		hasUserPass := false
		for _, a := range c.AuthMethods {
			if a != nil && a.GetCode() == AuthMethodUserPass {
				hasUserPass = true
				break
			}
		}
		if !hasUserPass {
			c.AuthMethods = append(c.AuthMethods, &UserPassAuthenticator{Credentials: c.Credentials})
		}
	}

	// Validate auth methods and build lookup table
	authMethods := make(map[uint8]Authenticator, len(c.AuthMethods))
	for _, a := range c.AuthMethods {
		if a == nil {
			return nil, errors.New("nil Authenticator in Config.AuthMethods")
		}
		if a.GetCode() == AuthMethodNoAcceptable {
			return nil, errors.New("invalid Authenticator code 0xff (AuthMethodNoAcceptable)")
		}
		authMethods[a.GetCode()] = a
	}

	// Ensure we have a DNS resolver
	if c.Resolver == nil {
		c.Resolver = DNSResolver{}
	}

	// Ensure we have a rule set
	if c.Rules == nil {
		c.Rules = PermitAll()
	}

	// Ensure we have a log target
	if c.Logger == nil {
		c.Logger = log.New(os.Stdout, "", log.LstdFlags)
	}

	return &Server{
		config:      &c,
		authMethods: authMethods,
	}, nil
}

func (s *Server) handshakeTimeout() time.Duration {
	if s.config == nil || s.config.HandshakeTimeout == 0 {
		return DefaultHandshakeTimeout
	}
	if s.config.HandshakeTimeout < 0 {
		return 0
	}
	return s.config.HandshakeTimeout
}

func (s *Server) dialTimeout() time.Duration {
	if s.config == nil || s.config.DialTimeout == 0 {
		return DefaultDialTimeout
	}
	if s.config.DialTimeout < 0 {
		return 0
	}
	return s.config.DialTimeout
}

func (s *Server) udpTimeout() time.Duration {
	if s.config == nil || s.config.UDPTimeout == 0 {
		return DefaultUDPTimeout
	}
	if s.config.UDPTimeout < 0 {
		return 0
	}
	return s.config.UDPTimeout
}

func (s *Server) resolver() NameResolver {
	if s.config != nil && s.config.Resolver != nil {
		return s.config.Resolver
	}
	return DNSResolver{}
}

func (s *Server) rules() RuleSet {
	if s.config != nil && s.config.Rules != nil {
		return s.config.Rules
	}
	return PermitAll()
}

func (s *Server) withDialTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout := s.dialTimeout(); timeout > 0 {
		return context.WithTimeout(ctx, timeout)
	}
	return ctx, func() {}
}

// sanitizeLogOutput escapes ASCII control characters (including CR, LF, and ESC)
// so untrusted data embedded in error messages cannot forge log lines or inject
// terminal escape sequences. It performs zero allocations when s is clean.
func sanitizeLogOutput(s string) string {
	first := -1
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			first = i
			break
		}
	}
	if first < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	b.WriteString(s[:first])
	for i := first; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\t':
			b.WriteString(`\t`)
		case c < 0x20 || c == 0x7f:
			const hex = "0123456789abcdef"
			b.WriteString(`\x`)
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0x0f])
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func (s *Server) logf(format string, args ...any) {
	if s.config != nil && s.config.Logger != nil {
		msg := fmt.Sprintf(format, args...)
		s.config.Logger.Printf("%s", sanitizeLogOutput(msg))
	}
}

// sendReply writes a SOCKS5 reply while enforcing HandshakeTimeout as a write
// deadline so a stalled peer cannot block the goroutine indefinitely after the
// initial handshake deadline has been cleared.
func (s *Server) sendReply(conn net.Conn, resp uint8, addr *AddrSpec) error {
	if timeout := s.handshakeTimeout(); timeout > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
		defer func() { _ = conn.SetWriteDeadline(time.Time{}) }()
	}
	return sendReply(conn, resp, addr)
}

// ListenAndServe creates a listener on network/addr and serves SOCKS5 connections.
func (s *Server) ListenAndServe(network, addr string) error {
	l, err := net.Listen(network, addr)
	if err != nil {
		return err
	}
	defer l.Close()
	return s.Serve(l)
}

// Serve accepts and serves connections from listener l.
func (s *Server) Serve(l net.Listener) error {
	// With a fixed BindPort and an IP listener, open the shared UDP relay up
	// front on the listener's address (the wildcard for 0.0.0.0/::), so the
	// port is reserved and bind errors surface here. Non-IP listeners (e.g.
	// unix sockets) skip this rather than expose the port on all interfaces;
	// relays are then opened on each connection's local IP as needed.
	if s.config != nil && s.config.BindPort > 0 {
		listenIP := addrIPFromNetAddr(l.Addr())
		listenZone := addrZoneFromNetAddr(l.Addr())
		if len(listenIP) > 0 {
			// Hold a reference for the lifetime of Serve; associations hold
			// their own, so the relay outlives Serve until they finish.
			_, release, err := s.acquireSharedUDP(listenIP, listenZone)
			if err != nil {
				return err
			}
			defer release()
		}
	}

	var acceptDelay time.Duration
	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
				if acceptDelay == 0 {
					acceptDelay = 5 * time.Millisecond
				} else {
					acceptDelay = min(acceptDelay*2, time.Second)
				}
				s.logf("socks: Accept error: %v; retrying in %v", err, acceptDelay)
				time.Sleep(acceptDelay)
				continue
			}
			return err
		}
		acceptDelay = 0
		go func() {
			_ = s.ServeConn(conn)
		}()
	}
}

// ServeConn serves a single SOCKS5 client connection.
func (s *Server) ServeConn(conn net.Conn) error {
	defer conn.Close()
	bufConn := getBufioReader(conn)
	defer func() {
		if bufConn != nil {
			putBufioReader(bufConn)
		}
	}()

	// Protect against slowloris / stalled handshakes with read and write deadlines.
	if timeout := s.handshakeTimeout(); timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	// Read the version byte
	version, err := bufConn.ReadByte()
	if err != nil {
		s.logf("socks: Failed to get version byte: %v", err)
		return err
	}

	// Ensure we are compatible
	if version != socks5Version {
		err := fmt.Errorf("unsupported SOCKS version: %d", version)
		s.logf("socks: %v", err)
		return err
	}

	// Authenticate the connection
	authContext, err := s.authenticate(conn, bufConn)
	if err != nil {
		err = fmt.Errorf("failed to authenticate: %w", err)
		s.logf("socks: %v", err)
		return err
	}

	request, err := NewRequest(bufConn)
	if err != nil {
		if errors.Is(err, errUnrecognizedAddrType) {
			if replyErr := sendReply(conn, ReplyAddrTypeNotSupported, nil); replyErr != nil {
				return fmt.Errorf("failed to send reply: %w", replyErr)
			}
		}
		return fmt.Errorf("failed to read destination address: %w", err)
	}

	// Extract any already-buffered pipelined bytes and return the bufio.Reader
	// to the pool immediately so long-lived TCP/UDP connections do not retain
	// a bufio buffer and TCP CONNECT can use zero-copy splice(2) on raw conn.
	if n := bufConn.Buffered(); n > 0 {
		buffered := make([]byte, n)
		if _, readErr := io.ReadFull(bufConn, buffered); readErr != nil {
			return fmt.Errorf("failed to drain buffered bytes: %w", readErr)
		}
		request.buffered = buffered
	}
	putBufioReader(bufConn)
	bufConn = nil
	request.bufConn = conn

	// Clear handshake deadline before proxying long-lived traffic.
	if s.handshakeTimeout() > 0 {
		_ = conn.SetDeadline(time.Time{})
	}

	request.AuthContext = authContext
	if client, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		request.RemoteAddr = &AddrSpec{IP: client.IP, Port: client.Port}
	} else if conn.RemoteAddr() != nil {
		if ip := addrIPFromNetAddr(conn.RemoteAddr()); len(ip) > 0 {
			var port int
			if _, portStr, splitErr := net.SplitHostPort(conn.RemoteAddr().String()); splitErr == nil {
				port, _ = strconv.Atoi(portStr)
			}
			request.RemoteAddr = &AddrSpec{IP: ip, Port: port}
		}
	}

	// Process the client request
	if err := s.handleRequest(request, conn); err != nil {
		err = fmt.Errorf("failed to handle request: %w", err)
		s.logf("socks: %v", err)
		return err
	}

	return nil
}
