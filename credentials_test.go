package socks5

import (
	"testing"
)

func TestStaticCredentials(t *testing.T) {
	creds := StaticCredentials{
		"foo": "bar",
		"baz": "",
	}

	if !creds.Valid("foo", "bar") {
		t.Fatalf("expect valid")
	}

	if !creds.Valid("baz", "") {
		t.Fatalf("expect valid")
	}

	if creds.Valid("foo", "") {
		t.Fatalf("expect invalid")
	}
}

func TestStaticCredentials_LengthMismatch(t *testing.T) {
	creds := StaticCredentials{"foo": "bar"}
	for _, p := range []string{"", "ba", "barr", "baz"} {
		if creds.Valid("foo", p) {
			t.Fatalf("unexpected match for %q", p)
		}
	}
	if creds.Valid("nobody", "") {
		t.Fatal("unknown user with empty password must not match")
	}
}
