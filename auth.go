package socks5

import (
	"errors"
	"fmt"
	"io"
)

/*********************************
    Clients Negotiation:

    +----+----------+----------+
    |VER | NMETHODS | METHODS  |
    +----+----------+----------+
    | 1  |    1     | 1 to 255 |
    +----+----------+----------+
**********************************/

// AuthMethods defined by RFC 1928.
const (
	// AuthMethodNoAuth X'00' NO AUTHENTICATION REQUIRED
	AuthMethodNoAuth = uint8(0)

	// X'01' GSSAPI

	// AuthMethodUserPass X'02' USERNAME/PASSWORD
	AuthMethodUserPass = uint8(2)

	// X'03' to X'7F' IANA ASSIGNED

	// X'80' to X'FE' RESERVED FOR PRIVATE METHODS

	// AuthMethodNoAcceptable X'FF' NO ACCEPTABLE METHODS
	AuthMethodNoAcceptable = uint8(255)
)

/************************************************
    rfc1929 client user/pass negotiation req
    +----+------+----------+------+----------+
    |VER | ULEN |  UNAME   | PLEN |  PASSWD  |
    +----+------+----------+------+----------+
    | 1  |  1   | 1 to 255 |  1   | 1 to 255 |
    +----+------+----------+------+----------+
************************************************/
/************************************************
    rfc1929 server user/pass negotiation resp
                +----+--------+
                |VER | STATUS |
                +----+--------+
                | 1  |   1    |
                +----+--------+
************************************************/

const (
	// AuthUserPassVersion is the current version of the username/password
	// subnegotiation (RFC 1929), which is X'01'.
	AuthUserPassVersion = uint8(1)
	// AuthUserPassStatusSuccess indicates authentication success (X'00').
	AuthUserPassStatusSuccess = uint8(0)
	// AuthUserPassStatusFailure indicates authentication failure (non-zero);
	// the server MUST close the connection.
	AuthUserPassStatusFailure = uint8(1)
)

var (
	// ErrUserAuthFailed is returned when username/password authentication fails.
	ErrUserAuthFailed = errors.New("user authentication failed")
	// ErrNoSupportedAuth is returned when no mutually supported authentication method is found.
	ErrNoSupportedAuth = errors.New("no supported authentication mechanism")
)

// AuthContext encapsulates authentication state provided during negotiation.
type AuthContext struct {
	// Provided auth method
	Method uint8
	// Payload provided during negotiation.
	// Keys depend on the used auth method.
	// For UserPassAuth contains Username.
	Payload map[string]string
}

// Authenticator handles SOCKS5 authentication subnegotiation.
type Authenticator interface {
	Authenticate(reader io.Reader, writer io.Writer) (*AuthContext, error)
	GetCode() uint8
}

// NoAuthAuthenticator handles the "No Authentication" mode.
type NoAuthAuthenticator struct{}

// GetCode returns AuthMethodNoAuth.
func (a NoAuthAuthenticator) GetCode() uint8 {
	return AuthMethodNoAuth
}

// Authenticate replies with AuthMethodNoAuth and returns an AuthContext.
func (a NoAuthAuthenticator) Authenticate(reader io.Reader, writer io.Writer) (*AuthContext, error) {
	_, err := writer.Write([]byte{socks5Version, AuthMethodNoAuth})
	return &AuthContext{Method: AuthMethodNoAuth}, err
}

// UserPassAuthenticator handles RFC 1929 username/password authentication.
type UserPassAuthenticator struct {
	Credentials CredentialStore
}

// GetCode returns AuthMethodUserPass.
func (a UserPassAuthenticator) GetCode() uint8 {
	return AuthMethodUserPass
}

// Authenticate performs RFC 1929 username/password negotiation.
func (a UserPassAuthenticator) Authenticate(reader io.Reader, writer io.Writer) (*AuthContext, error) {
	// Tell the client to use user/pass auth
	if _, err := writer.Write([]byte{socks5Version, AuthMethodUserPass}); err != nil {
		return nil, err
	}

	// Get the version and username length
	header := []byte{0, 0}
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, err
	}

	// Ensure we are compatible
	if header[0] != AuthUserPassVersion {
		return nil, fmt.Errorf("unsupported auth version: %v", header[0])
	}

	// Get the user name
	userLen := int(header[1])
	user := make([]byte, userLen)
	if _, err := io.ReadFull(reader, user); err != nil {
		return nil, err
	}

	// Get the password length
	if _, err := io.ReadFull(reader, header[:1]); err != nil {
		return nil, err
	}

	// Get the password
	passLen := int(header[0])
	pass := make([]byte, passLen)
	if _, err := io.ReadFull(reader, pass); err != nil {
		return nil, err
	}
	defer clear(pass)

	// Verify the password (fail closed if Credentials store is nil)
	if a.Credentials != nil && a.Credentials.Valid(string(user), string(pass)) {
		if _, err := writer.Write([]byte{AuthUserPassVersion, AuthUserPassStatusSuccess}); err != nil {
			return nil, err
		}
	} else {
		if _, err := writer.Write([]byte{AuthUserPassVersion, AuthUserPassStatusFailure}); err != nil {
			return nil, err
		}
		return nil, ErrUserAuthFailed
	}

	// Done
	return &AuthContext{
		Method:  AuthMethodUserPass,
		Payload: map[string]string{"Username": string(user)},
	}, nil
}

// authenticate handles connection authentication negotiation.
// It selects the first method from the server's configured preference order
// that the client offered, preventing client-driven auth downgrade.
func (s *Server) authenticate(conn io.Writer, bufConn io.Reader) (*AuthContext, error) {
	// Get the methods offered by the client
	methods, err := readMethods(bufConn)
	if err != nil {
		return nil, fmt.Errorf("failed to get auth methods: %w", err)
	}

	// Track which methods the client offered
	var offered [256]bool
	for _, method := range methods {
		offered[method] = true
	}

	// Select a usable method according to the server's preference order
	if s.config != nil {
		for _, cator := range s.config.AuthMethods {
			if cator != nil && offered[cator.GetCode()] {
				return cator.Authenticate(bufConn, conn)
			}
		}
	}

	// Fallback to map lookup if Server was constructed without config.AuthMethods populated
	for _, method := range methods {
		if cator, found := s.authMethods[method]; found {
			return cator.Authenticate(bufConn, conn)
		}
	}

	// No usable method found
	return nil, noAcceptableAuth(conn)
}

// noAcceptableAuth handles when we have no eligible authentication mechanism.
func noAcceptableAuth(conn io.Writer) error {
	if _, err := conn.Write([]byte{socks5Version, AuthMethodNoAcceptable}); err != nil {
		return err
	}
	return ErrNoSupportedAuth
}

// readMethods reads the number of auth methods and the method bytes.
func readMethods(r io.Reader) ([]byte, error) {
	header := []byte{0}
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}

	numMethods := int(header[0])
	methods := make([]byte, numMethods)
	if _, err := io.ReadFull(r, methods); err != nil {
		return nil, err
	}
	return methods, nil
}
