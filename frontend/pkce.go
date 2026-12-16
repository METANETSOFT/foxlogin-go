package frontend

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
)

// PKCE is a PKCE pair for the hosted pages.
type PKCE struct {
	// CodeVerifier is the secret half: keep it (e.g. in the visitor's server-side session)
	// until the return.
	CodeVerifier string
	// CodeChallenge is its S256 challenge, for hosted.SignInURL.
	CodeChallenge string
}

// NewPKCE returns a random code verifier (43 characters) and its S256 challenge.
func NewPKCE() (*PKCE, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, &Error{Status: 0, Code: "random_unavailable", Message: fmt.Sprintf("could not read random bytes: %v", err)}
	}
	verifier := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(verifier))
	return &PKCE{CodeVerifier: verifier, CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:])}, nil
}
