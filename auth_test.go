package socks5

import (
	"bytes"
	"errors"
	"testing"
)

func TestNoAuth(t *testing.T) {
	req := bytes.NewBuffer(nil)
	req.Write([]byte{1, AuthMethodNoAuth})
	var resp bytes.Buffer

	s, _ := New(&Config{})
	ctx, err := s.authenticate(&resp, req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}

	if ctx.Method != AuthMethodNoAuth {
		t.Fatal("Invalid Context Method")
	}

	out := resp.Bytes()
	if !bytes.Equal(out, []byte{socks5Version, AuthMethodNoAuth}) {
		t.Fatalf("bad: %v", out)
	}
}

func TestPasswordAuth_Valid(t *testing.T) {
	req := bytes.NewBuffer(nil)
	req.Write([]byte{2, AuthMethodNoAuth, AuthMethodUserPass})
	req.Write([]byte{1, 3, 'f', 'o', 'o', 3, 'b', 'a', 'r'})
	var resp bytes.Buffer

	cred := StaticCredentials{
		"foo": "bar",
	}

	cator := UserPassAuthenticator{Credentials: cred}

	s, _ := New(&Config{AuthMethods: []Authenticator{cator}})

	ctx, err := s.authenticate(&resp, req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}

	if ctx.Method != AuthMethodUserPass {
		t.Fatal("Invalid Context Method")
	}

	val, ok := ctx.Payload["Username"]
	if !ok {
		t.Fatal("Missing key Username in auth context's payload")
	}

	if val != "foo" {
		t.Fatal("Invalid Username in auth context's payload")
	}

	out := resp.Bytes()
	if !bytes.Equal(out, []byte{socks5Version, AuthMethodUserPass, 1, AuthUserPassStatusSuccess}) {
		t.Fatalf("bad: %v", out)
	}
}

func TestPasswordAuth_Invalid(t *testing.T) {
	req := bytes.NewBuffer(nil)
	req.Write([]byte{2, AuthMethodNoAuth, AuthMethodUserPass})
	req.Write([]byte{1, 3, 'f', 'o', 'o', 3, 'b', 'a', 'z'})
	var resp bytes.Buffer

	cred := StaticCredentials{
		"foo": "bar",
	}
	cator := UserPassAuthenticator{Credentials: cred}
	s, _ := New(&Config{AuthMethods: []Authenticator{cator}})

	ctx, err := s.authenticate(&resp, req)
	if err != ErrUserAuthFailed {
		t.Fatalf("err: %v", err)
	}

	if ctx != nil {
		t.Fatal("Invalid Context Method")
	}

	out := resp.Bytes()
	if !bytes.Equal(out, []byte{socks5Version, AuthMethodUserPass, 1, AuthUserPassStatusFailure}) {
		t.Fatalf("bad: %v", out)
	}
}

func TestNoSupportedAuth(t *testing.T) {
	req := bytes.NewBuffer(nil)
	req.Write([]byte{1, AuthMethodNoAuth})
	var resp bytes.Buffer

	cred := StaticCredentials{
		"foo": "bar",
	}
	cator := UserPassAuthenticator{Credentials: cred}

	s, _ := New(&Config{AuthMethods: []Authenticator{cator}})

	ctx, err := s.authenticate(&resp, req)
	if err != ErrNoSupportedAuth {
		t.Fatalf("err: %v", err)
	}

	if ctx != nil {
		t.Fatal("Invalid Context Method")
	}

	out := resp.Bytes()
	if !bytes.Equal(out, []byte{socks5Version, AuthMethodNoAcceptable}) {
		t.Fatalf("bad: %v", out)
	}
}

func TestAuth_ServerPreferencePreventsDowngrade(t *testing.T) {
	// Client puts NoAuth first, UserPass second.
	// Server prefers UserPass over NoAuth -> MUST choose UserPass.
	req := bytes.NewBuffer(nil)
	req.Write([]byte{2, AuthMethodNoAuth, AuthMethodUserPass})
	req.Write([]byte{1, 3, 'f', 'o', 'o', 3, 'b', 'a', 'r'})
	var resp bytes.Buffer

	s, err := New(&Config{
		AuthMethods: []Authenticator{
			&UserPassAuthenticator{Credentials: StaticCredentials{"foo": "bar"}},
			&NoAuthAuthenticator{},
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	ctx, err := s.authenticate(&resp, req)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if ctx.Method != AuthMethodUserPass {
		t.Fatalf("expected server-preferred UserPass (%d), got %d", AuthMethodUserPass, ctx.Method)
	}
}

func TestPasswordAuth_NilCredentialsFailsClosed(t *testing.T) {
	req := bytes.NewBuffer([]byte{1, 3, 'f', 'o', 'o', 3, 'b', 'a', 'r'})
	var resp bytes.Buffer

	cator := UserPassAuthenticator{Credentials: nil}
	ctx, err := cator.Authenticate(req, &resp)
	if !errors.Is(err, ErrUserAuthFailed) {
		t.Fatalf("expected ErrUserAuthFailed, got %v", err)
	}
	if ctx != nil {
		t.Fatalf("expected nil context, got %v", ctx)
	}
	if !bytes.Equal(resp.Bytes(), []byte{socks5Version, AuthMethodUserPass, 1, AuthUserPassStatusFailure}) {
		t.Fatalf("unexpected response: %v", resp.Bytes())
	}
}

func TestAuth_EdgeCases(t *testing.T) {
	s, _ := New(&Config{Credentials: StaticCredentials{"u": "p"}})

	t.Run("zero methods", func(t *testing.T) {
		var resp bytes.Buffer
		_, err := s.authenticate(&resp, bytes.NewBuffer([]byte{0}))
		if !errors.Is(err, ErrNoSupportedAuth) {
			t.Fatalf("expected ErrNoSupportedAuth, got %v", err)
		}
		if !bytes.Equal(resp.Bytes(), []byte{socks5Version, AuthMethodNoAcceptable}) {
			t.Fatalf("bad reply: %v", resp.Bytes())
		}
	})

	t.Run("unsupported auth subnegotiation version", func(t *testing.T) {
		var resp bytes.Buffer
		req := bytes.NewBuffer([]byte{1, AuthMethodUserPass, 0x02, 1, 'u', 1, 'p'})
		_, err := s.authenticate(&resp, req)
		if err == nil {
			t.Fatal("expected error for unsupported subnegotiation version")
		}
	})

	t.Run("truncated credentials", func(t *testing.T) {
		var resp bytes.Buffer
		req := bytes.NewBuffer([]byte{1, AuthMethodUserPass, 1, 5, 'u'})
		_, err := s.authenticate(&resp, req)
		if err == nil {
			t.Fatal("expected error for truncated username")
		}
	})
}
