// Package hosted is the sign-in pages Fox Login hosts for the application (sign-in,
// sign-up, password reset and sign-out), for the Fox Login frontend client. Import it only
// when the application uses them:
//
//	import "github.com/METANETSOFT/foxlogin-go/frontend/hosted"
//
//	pkce, _ := frontend.NewPKCE()
//	u, err := hosted.SignInURL(fox, hosted.SignInURLInput{RedirectURI: cb, State: st, CodeChallenge: pkce.CodeChallenge})
package hosted

import (
	"context"
	"crypto/subtle"
	"net/url"

	"github.com/METANETSOFT/foxlogin-go/frontend"
	"github.com/METANETSOFT/foxlogin-go/internal/core"
)

// SignInURLInput is the input for SignInURL.
type SignInURLInput struct {
	RedirectURI string
	// State is returned unchanged; keep it and pass it to HandleRedirect. Required.
	State string
	// CodeChallenge comes from NewPKCE.
	CodeChallenge string
	Locale        string // "en", "tr" or "de"; optional
	// Page is "sign-in" (the default), "sign-up" or "reset-password".
	Page string
}

// SignInURL returns the URL of a page Fox Login hosts for the application; redirect the
// browser to it. The page returns to RedirectURI with code, state and fox_region.
func SignInURL(fox *frontend.FoxLoginFrontend, in SignInURLInput) (string, error) {
	c := core.FrontendOf(fox)
	page := in.Page
	if page == "" {
		page = "sign-in"
	}
	if page != "sign-in" && page != "sign-up" && page != "reset-password" {
		return "", &frontend.Error{Status: 0, Code: "invalid_field", Message: "Page must be sign-in, sign-up or reset-password.", Details: map[string]any{"field": "page"}}
	}
	if in.State == "" {
		return "", &frontend.Error{Status: 0, Code: "invalid_state", Message: "State is required: keep it and compare it on return."}
	}
	q := url.Values{}
	q.Set("publishable_key", c.Key())
	q.Set("redirect_uri", in.RedirectURI)
	q.Set("state", in.State)
	q.Set("code_challenge", in.CodeChallenge)
	q.Set("code_challenge_method", "S256")
	if in.Locale != "" {
		q.Set("locale", in.Locale)
	}
	return core.Relocate(c.Discovery().Current(), c.EntryHostNow()+"/hosted/"+page+"?"+q.Encode()), nil
}

// ExchangeCodeInput is the payload for ExchangeCode.
type ExchangeCodeInput struct {
	Code         string
	CodeVerifier string
	RedirectURI  string
	Region       string // the fox_region query parameter; optional
}

// ExchangeCode exchanges the code a hosted page returned for a session, at the region
// in fox_region. A refusal is invalid_grant (400) with Details["reason"].
func ExchangeCode(ctx context.Context, fox *frontend.FoxLoginFrontend, in ExchangeCodeInput) (*frontend.SignInResult, error) {
	c := core.FrontendOf(fox)
	host := c.EntryHost(ctx)
	if in.Region != "" {
		host = c.HostOf(ctx, in.Region)
	}
	return c.CompleteSignIn(ctx, host, "/v1/client/hosted/token", map[string]any{
		"code": in.Code, "code_verifier": in.CodeVerifier, "redirect_uri": in.RedirectURI,
	})
}

// RedirectInput is what you kept when you sent the browser to a hosted page.
type RedirectInput struct {
	State        string
	CodeVerifier string
	RedirectURI  string
}

// HandleRedirect handles the query of the page a hosted page returns to. It returns
// (nil, nil) when the query carries no code, fails with invalid_state (400) unless the state
// is the one you kept, and otherwise exchanges the code at fox_region and signs the user in.
func HandleRedirect(ctx context.Context, fox *frontend.FoxLoginFrontend, query url.Values, kept RedirectInput) (*frontend.SignInResult, error) {
	code := query.Get("code")
	if code == "" {
		return nil, nil
	}
	if kept.State == "" || subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(kept.State)) != 1 {
		return nil, &frontend.Error{Status: 400, Code: "invalid_state", Message: "The sign-in did not start in this browser. Start again."}
	}
	return ExchangeCode(ctx, fox, ExchangeCodeInput{
		Code: code, CodeVerifier: kept.CodeVerifier, RedirectURI: kept.RedirectURI, Region: query.Get("fox_region"),
	})
}

// SignOutURLInput is the input for SignOutURL.
type SignOutURLInput struct {
	RedirectURI string
	State       string // optional
	Locale      string // optional
}

// SignOutURL returns the URL of the hosted sign-out page for the current session, at
// the user's region. It returns "" when nobody is signed in or the stored session has no id
// (sessions stored by an SDK older than 0.10).
func SignOutURL(ctx context.Context, fox *frontend.FoxLoginFrontend, in SignOutURLInput) (string, error) {
	c := core.FrontendOf(fox)
	sessionID, err := c.SessionID(ctx)
	if err != nil {
		return "", err
	}
	if sessionID == "" {
		return "", nil
	}
	q := url.Values{}
	q.Set("publishable_key", c.Key())
	q.Set("redirect_uri", in.RedirectURI)
	q.Set("session_id", sessionID)
	if in.State != "" {
		q.Set("state", in.State)
	}
	if in.Locale != "" {
		q.Set("locale", in.Locale)
	}
	return core.Relocate(fox.GetDiscovery(ctx), fox.AccountHost(ctx)+"/hosted/sign-out?"+q.Encode()), nil
}
