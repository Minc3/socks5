package socks5

import "crypto/subtle"

// CredentialStore is used to support user/pass authentication.
type CredentialStore interface {
	Valid(user, password string) bool
}

// StaticCredentials enables using a map directly as a credential store.
type StaticCredentials map[string]string

// Valid checks whether the username and password match the stored credentials
// using constant-time comparison to mitigate timing side-channel attacks.
func (s StaticCredentials) Valid(user, password string) bool {
	pass, ok := s[user]
	if !ok {
		// Perform a dummy constant-time comparison to reduce timing variance.
		subtle.ConstantTimeCompare([]byte(password), []byte(password))
		return false
	}
	return subtle.ConstantTimeCompare([]byte(password), []byte(pass)) == 1
}
