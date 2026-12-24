package frontend

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"github.com/METANETSOFT/foxlogin-go/internal/core"
)

// PKCE is a PKCE pair (RFC 7636, S256) for the hosted pages and for magic links whose verifier
// the application keeps itself.
type PKCE struct {
	// CodeVerifier is the secret half: keep it (e.g. in the visitor's server-side session)
	// until the return.
	CodeVerifier string
	// CodeChallenge is its S256 challenge, for hosted.SignInURL and magiclink.Send.
	CodeChallenge string
}

// NewPKCE returns a random code verifier (43 characters) and its S256 challenge.
func NewPKCE() (*PKCE, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, &Error{Status: 0, Code: "random_unavailable", Message: fmt.Sprintf("could not read random bytes: %v", err)}
	}
	verifier := base64.RawURLEncoding.EncodeToString(raw)
	return &PKCE{CodeVerifier: verifier, CodeChallenge: core.S256Challenge(verifier)}, nil
}
