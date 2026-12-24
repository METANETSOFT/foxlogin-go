// Package magiclink is sign-in by an emailed link for the Fox Login frontend client. Import
// it only when the application sends magic links:
//
//	import "github.com/METANETSOFT/foxlogin-go/frontend/magiclink"
//
//	_, err := magiclink.Send(ctx, fox, magiclink.SendInput{Email: email, RedirectURI: cb})
//	res, err := magiclink.HandleRedirect(ctx, fox, r.URL.Query()) // on the return page
//
// A link works once, for 15 minutes, and only where it was asked for: Send makes a PKCE
// verifier (S256), keeps it in the client's session storage and sends its challenge; the other
// calls send the verifier. So the client that handles the return must have the storage of the
// client that asked. With the default in-memory storage that is the same client.
//
// A web backend that serves many visitors keeps the verifier itself, one per visitor:
//
//	pkce, err := frontend.NewPKCE() // keep pkce.CodeVerifier in the visitor's own session
//	_, err = magiclink.Send(ctx, fox, magiclink.SendInput{Email: email, RedirectURI: cb, CodeChallenge: pkce.CodeChallenge})
//	res, err := magiclink.HandleRedirectWithVerifier(ctx, fox, r.URL.Query(), codeVerifier)
package magiclink

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"time"

	"github.com/METANETSOFT/foxlogin-go/frontend"
	"github.com/METANETSOFT/foxlogin-go/internal/core"
)

// life is how long the verifier is kept after the last request: as long as a link works.
const life = 15 * time.Minute

// kept is the stored verifier, under "<storage key>:magic".
type kept struct {
	V  string `json:"v"`
	At int64  `json:"at"` // unix milliseconds of the last request
}

func storageKey(c core.Frontend) string { return c.StorageKey() + ":magic" }

// storedVerifier returns the live verifier of the links this client asked for; "" when there
// is none (missing, malformed or expired).
func storedVerifier(ctx context.Context, c core.Frontend) (string, error) {
	raw, ok, err := c.Storage().Get(ctx, storageKey(c))
	if err != nil {
		return "", &frontend.Error{Status: 0, Code: "storage_error", Message: fmt.Sprintf("could not read session storage: %v", err)}
	}
	var k kept
	if !ok || json.Unmarshal([]byte(raw), &k) != nil || time.Now().UnixMilli()-k.At >= life.Milliseconds() {
		return "", nil
	}
	return k.V, nil
}

// startStored returns the challenge of the stored verifier, making one when there is none. The
// 15 minutes start again. A verifier that is still live is kept, so an earlier link still works.
func startStored(ctx context.Context, c core.Frontend) (string, error) {
	mu := c.MagicLinkMu()
	mu.Lock()
	defer mu.Unlock()
	verifier, err := storedVerifier(ctx, c)
	if err != nil {
		return "", err
	}
	if verifier == "" {
		pkce, err := frontend.NewPKCE()
		if err != nil {
			return "", err
		}
		verifier = pkce.CodeVerifier
	}
	raw, err := json.Marshal(kept{V: verifier, At: time.Now().UnixMilli()})
	if err != nil {
		return "", &frontend.Error{Status: 0, Code: "storage_error", Message: "could not encode the magic-link verifier"}
	}
	if err := c.Storage().Set(ctx, storageKey(c), string(raw)); err != nil {
		return "", &frontend.Error{Status: 0, Code: "storage_error", Message: fmt.Sprintf("could not write session storage: %v", err)}
	}
	return core.S256Challenge(verifier), nil
}

// forget removes the stored verifier after a sign-in. A storage error is ignored: the sign-in
// is done, and the verifier is of no use for a used link.
func forget(ctx context.Context, c core.Frontend) {
	mu := c.MagicLinkMu()
	mu.Lock()
	defer mu.Unlock()
	_ = c.Storage().Remove(ctx, storageKey(c))
}

// SendInput is the payload for Send.
type SendInput struct {
	Email string
	// RedirectURI is the page of yours the link returns to (one of the application's redirect
	// URLs), with fox_magic and fox_region in the query.
	RedirectURI string
	// CodeChallenge is for an application that keeps the verifier itself (see
	// frontend.NewPKCE): it is sent and nothing is stored; pass the verifier to
	// HandleRedirectWithVerifier, SignIn or SignInWithCode. Optional.
	CodeChallenge string
}

// Send emails a sign-in link, and in the same email a six-digit code for SignInWithCode. It
// always resolves to {Status: "link_sent"}. Without in.CodeChallenge it keeps a PKCE verifier
// in the client's session storage for 15 minutes; asking again keeps the same verifier, so an
// earlier link still works. Do not share one client between several visitors that way.
func Send(ctx context.Context, fox *frontend.FoxLoginFrontend, in SendInput) (*frontend.SignUpResult, error) {
	c := core.FrontendOf(fox)
	host, err := c.HostForEmail(ctx, in.Email)
	if err != nil {
		return nil, err
	}
	challenge := in.CodeChallenge
	if challenge == "" {
		if challenge, err = startStored(ctx, c); err != nil {
			return nil, err
		}
	}
	var out frontend.SignUpResult
	if err := c.PostTo(ctx, host, "/v1/client/sign_in/magic_link", map[string]any{
		"email": in.Email, "redirect_uri": in.RedirectURI, "code_challenge": challenge,
	}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SignInInput is the payload for SignIn.
type SignInInput struct {
	Token  string // the fox_magic query parameter
	Region string // the fox_region query parameter; optional
	// CodeVerifier is the verifier whose challenge was given to Send. Optional: without it the
	// verifier Send stored is used.
	CodeVerifier string
}

// SignIn signs in with the token of a magic link, at the region the link names, with the
// verifier Send stored (or in.CodeVerifier). HandleRedirect does this for you. A client that
// did not ask for the link gets an *Error with code link_other_browser
// (frontend.CodeLinkOtherBrowser): nobody is signed in and the link stays usable. The stored
// verifier is removed when the sign-in succeeds, also when a second factor is still needed.
func SignIn(ctx context.Context, fox *frontend.FoxLoginFrontend, in SignInInput) (*frontend.SignInResult, error) {
	c := core.FrontendOf(fox)
	verifier := in.CodeVerifier
	if verifier == "" {
		var err error
		if verifier, err = storedVerifier(ctx, c); err != nil {
			return nil, err
		}
	}
	host := c.EntryHost(ctx)
	if in.Region != "" {
		host = c.HostOf(ctx, in.Region)
	}
	body := map[string]any{"token": in.Token}
	core.SetIf(body, "code_verifier", verifier)
	res, err := c.CompleteSignIn(ctx, host, "/v1/client/sign_in/magic_link/verify", body)
	if err != nil {
		return nil, err
	}
	if in.CodeVerifier == "" {
		forget(ctx, c)
	}
	return res, nil
}

// SignInWithCodeInput is the payload for SignInWithCode.
type SignInWithCodeInput struct {
	Email string // the address the link was sent to
	Code  string // the six digits from the email
	// CodeVerifier is the verifier whose challenge was given to Send. Optional: without it the
	// verifier Send stored is used.
	CodeVerifier string
}

// SignInWithCode is for an email opened on another device: the person types the six-digit code
// from that email where they asked for the link, and is signed in there. It returns an *Error
// with code magic_link_not_started (Status 0, nothing is sent) when this client has no live
// verifier, invalid_code for a wrong code and too_many_wrong_codes after too many of them
// (wait RetryAfter seconds; the link itself keeps working).
func SignInWithCode(ctx context.Context, fox *frontend.FoxLoginFrontend, in SignInWithCodeInput) (*frontend.SignInResult, error) {
	c := core.FrontendOf(fox)
	verifier := in.CodeVerifier
	if verifier == "" {
		var err error
		if verifier, err = storedVerifier(ctx, c); err != nil {
			return nil, err
		}
	}
	if verifier == "" {
		return nil, &frontend.Error{
			Status:  0,
			Code:    frontend.CodeMagicLinkNotStarted,
			Message: "This browser did not ask for a sign-in link, or asked more than 15 minutes ago. Send a new link.",
		}
	}
	host, err := c.HostForEmail(ctx, in.Email)
	if err != nil {
		return nil, err
	}
	res, err := c.CompleteSignIn(ctx, host, "/v1/client/sign_in/magic_link/code", map[string]any{
		"email": in.Email, "code": in.Code, "code_verifier": verifier,
	})
	if err != nil {
		return nil, err
	}
	if in.CodeVerifier == "" {
		forget(ctx, c)
	}
	return res, nil
}

// HandleRedirect handles the query of the page a magic link returns to (r.URL.Query()). It
// returns (nil, nil) when the query carries no fox_magic (a social return is handled by
// social.HandleRedirect). The link signs in at the region it names (fox_region), with the
// verifier Send stored: there is no state to compare, because the link only works for the
// client that asked for it. Elsewhere it fails with link_other_browser (see SignIn).
func HandleRedirect(ctx context.Context, fox *frontend.FoxLoginFrontend, query url.Values) (*frontend.RedirectResult, error) {
	return HandleRedirectWithVerifier(ctx, fox, query, "")
}

// HandleRedirectWithVerifier is HandleRedirect for an application that keeps the verifier
// itself: codeVerifier is the one whose challenge was given to Send. With "" it is
// HandleRedirect.
func HandleRedirectWithVerifier(ctx context.Context, fox *frontend.FoxLoginFrontend, query url.Values, codeVerifier string) (*frontend.RedirectResult, error) {
	magic := query.Get("fox_magic")
	if magic == "" {
		return nil, nil
	}
	res, err := SignIn(ctx, fox, SignInInput{Token: magic, Region: query.Get("fox_region"), CodeVerifier: codeVerifier})
	if err != nil {
		return nil, err
	}
	return &frontend.RedirectResult{Status: res.Status, SignIn: res}, nil
}
