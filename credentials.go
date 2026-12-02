package socks5

import (
	"crypto/sha256"
	"crypto/subtle"
)

// CredentialStore is used to support user/pass authentication.
type CredentialStore interface {
	Valid(user, password string) bool
}

// StaticCredentials enables using a map directly as a credential store.
type StaticCredentials map[string]string

// Valid checks whether the username and password match the stored credentials
// using constant-time comparison to mitigate timing side-channel attacks.
// Both values are hashed to a fixed length first, because
// subtle.ConstantTimeCompare returns immediately on a length mismatch and would
// otherwise leak the stored password's length.
func (s StaticCredentials) Valid(user, password string) bool {
	pass, ok := s[user]
	given := sha256.Sum256([]byte(password))
	want := sha256.Sum256([]byte(pass))
	match := subtle.ConstantTimeCompare(given[:], want[:]) == 1
	return ok && match
}
