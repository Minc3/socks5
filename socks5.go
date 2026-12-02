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
	"sync"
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
)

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
	config      *Config
	authMethods map[uint8]Authenticator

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

func (s *Server) withDialTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout := s.dialTimeout(); timeout > 0 {
		return context.WithTimeout(ctx, timeout)
	}
	return ctx, func() {}
}

func (s *Server) logf(format string, args ...any) {
	if s.config != nil && s.config.Logger != nil {
		s.config.Logger.Printf(format, args...)
	}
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
	if s.config.BindPort > 0 {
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

	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			_ = s.ServeConn(conn)
		}()
	}
}

// ServeConn serves a single SOCKS5 client connection.
func (s *Server) ServeConn(conn net.Conn) error {
	defer conn.Close()
	bufConn := bufio.NewReader(conn)

	// Protect against slowloris / stalled handshakes with read and write deadlines.
	if timeout := s.handshakeTimeout(); timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
	}

	// Read the version byte
	version := []byte{0}
	if _, err := io.ReadFull(bufConn, version); err != nil {
		s.logf("socks: Failed to get version byte: %v", err)
		return err
	}

	// Ensure we are compatible
	if version[0] != socks5Version {
		err := fmt.Errorf("unsupported SOCKS version: %d", version[0])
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

	// Clear handshake deadline before proxying long-lived traffic.
	if s.handshakeTimeout() > 0 {
		_ = conn.SetDeadline(time.Time{})
	}

	request.AuthContext = authContext
	if client, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		request.RemoteAddr = &AddrSpec{IP: client.IP, Port: client.Port}
	} else if conn.RemoteAddr() != nil {
		if host, portStr, splitErr := net.SplitHostPort(conn.RemoteAddr().String()); splitErr == nil {
			if ip := net.ParseIP(host); ip != nil {
				port, _ := strconv.Atoi(portStr)
				request.RemoteAddr = &AddrSpec{IP: ip, Port: port}
			}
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
