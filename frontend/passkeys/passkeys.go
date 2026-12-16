// Package passkeys is passkeys (WebAuthn) for the Fox Login frontend client: adding,
// listing, renaming and removing the signed-in user's passkeys, signing in with one and using
// one as the second factor. Import it only when the application uses passkeys:
//
//	import "github.com/METANETSOFT/foxlogin-go/frontend/passkeys"
//
//	list, err := passkeys.List(ctx, fox)
//
// Go has no WebAuthn prompt. Hand Challenge.Options (its "publicKey" member) to the browser
// (navigator.credentials.create / .get) and send the credential's toJSON() back as
// Credential.
package passkeys

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/METANETSOFT/foxlogin-go/frontend"
	"github.com/METANETSOFT/foxlogin-go/internal/core"
)

// Challenge is the start of a passkey ceremony.
type Challenge struct {
	// PasskeyToken is sent back with the browser's answer. It works once, for 5 minutes.
	PasskeyToken string `json:"passkey_token"`
	// Options is the JSON object for the browser: {"publicKey": {...}}.
	Options   json.RawMessage `json:"options"`
	ExpiresIn int64           `json:"expires_in"`
}

// StartRegistration is step 1 of the signed-in user adding a passkey: the creation
// options.
func StartRegistration(ctx context.Context, fox *frontend.FoxLoginFrontend) (*Challenge, error) {
	c := core.FrontendOf(fox)
	var out Challenge
	if err := c.Authed(ctx, http.MethodPost, "/v1/client/passkeys/register/start", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// FinishRegistrationInput is the payload for FinishRegistration.
type FinishRegistrationInput struct {
	PasskeyToken string
	// Credential is the browser's answer: anything that marshals to the credential's JSON
	// (a json.RawMessage, a map, ...).
	Credential any
	Name       string // optional, e.g. "MacBook"
}

// FinishRegistration is step 2: the browser's answer. It returns the new passkey.
func FinishRegistration(ctx context.Context, fox *frontend.FoxLoginFrontend, in FinishRegistrationInput) (*frontend.Passkey, error) {
	c := core.FrontendOf(fox)
	body := map[string]any{"passkey_token": in.PasskeyToken, "credential": in.Credential}
	if in.Name != "" {
		body["name"] = in.Name
	}
	var out frontend.Passkey
	if err := c.Authed(ctx, http.MethodPost, "/v1/client/passkeys/register/finish", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// List lists the signed-in user's passkeys.
func List(ctx context.Context, fox *frontend.FoxLoginFrontend) ([]frontend.Passkey, error) {
	c := core.FrontendOf(fox)
	var out struct {
		Data []frontend.Passkey `json:"data"`
	}
	if err := c.Authed(ctx, http.MethodGet, "/v1/client/passkeys", nil, &out); err != nil {
		return nil, err
	}
	if out.Data == nil {
		out.Data = []frontend.Passkey{}
	}
	return out.Data, nil
}

// Rename renames one of the signed-in user's passkeys.
func Rename(ctx context.Context, fox *frontend.FoxLoginFrontend, id, name string) (*frontend.Passkey, error) {
	c := core.FrontendOf(fox)
	var out frontend.Passkey
	if err := c.Authed(ctx, http.MethodPatch, "/v1/client/passkeys/"+url.PathEscape(id), map[string]any{"name": name}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Delete removes one of the signed-in user's passkeys.
func Delete(ctx context.Context, fox *frontend.FoxLoginFrontend, id string) error {
	c := core.FrontendOf(fox)
	return c.Authed(ctx, http.MethodDelete, "/v1/client/passkeys/"+url.PathEscape(id), nil, nil)
}

// StartSignIn starts a sign-in with a passkey, with no email typed: the request
// options.
func StartSignIn(ctx context.Context, fox *frontend.FoxLoginFrontend) (*Challenge, error) {
	c := core.FrontendOf(fox)
	var out Challenge
	if err := c.Post(ctx, "/v1/client/sign_in/passkey", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// FinishSignInInput is the payload for FinishSignIn.
type FinishSignInInput struct {
	PasskeyToken string
	Credential   any
}

// FinishSignIn sends the browser's answer and signs the user in.
func FinishSignIn(ctx context.Context, fox *frontend.FoxLoginFrontend, in FinishSignInInput) (*frontend.SignInResult, error) {
	c := core.FrontendOf(fox)
	return c.CompleteSignIn(ctx, c.EntryHost(ctx), "/v1/client/sign_in/passkey/verify",
		map[string]any{"passkey_token": in.PasskeyToken, "credential": in.Credential})
}

// StartMfa returns the request options for the user's passkey during a sign-in that
// returned MFARequired with "passkey" in Factors.
func StartMfa(ctx context.Context, fox *frontend.FoxLoginFrontend, mfaToken string) (*Challenge, error) {
	c := core.FrontendOf(fox)
	var out Challenge
	if err := c.PostTo(ctx, c.MfaHost(mfaToken), "/v1/client/sign_in/mfa/passkey", map[string]any{"mfa_token": mfaToken}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// FinishMfaInput is the payload for FinishMfa.
type FinishMfaInput struct {
	MFAToken     string
	PasskeyToken string
	Credential   any
}

// FinishMfa uses the passkey as the second factor: it finishes the sign-in, stores the
// session and returns the user.
func FinishMfa(ctx context.Context, fox *frontend.FoxLoginFrontend, in FinishMfaInput) (*frontend.User, error) {
	c := core.FrontendOf(fox)
	host := c.MfaHost(in.MFAToken)
	var s frontend.Session
	if err := c.PostTo(ctx, host, "/v1/client/sign_in/mfa/passkey/verify", map[string]any{
		"mfa_token": in.MFAToken, "passkey_token": in.PasskeyToken, "credential": in.Credential,
	}, &s); err != nil {
		return nil, err
	}
	c.TakeMfaHost(in.MFAToken)
	if err := c.Save(ctx, s.User, s.TokenPair, host); err != nil {
		return nil, err
	}
	return &s.User, nil
}
