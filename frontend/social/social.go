// Package social is sign-in with Google, Microsoft, GitHub and Apple for the Fox Login
// frontend client: the start URLs, the return page (HandleRedirect) and completing a new
// Google user's sign-up. Import it only when the application offers social sign-in:
//
//	import (
//		"github.com/METANETSOFT/foxlogin-go/frontend"
//		"github.com/METANETSOFT/foxlogin-go/frontend/social"
//	)
//
//	u, err := social.OAuthSignInURL(fox, social.OAuthSignInURLInput{Provider: "github", RedirectURI: cb, State: st})
//
// HandleRedirect handles social returns only; magic-link returns are handled by
// magiclink.HandleRedirect. The all-in-one foxlogin.Client.HandleRedirect does both.
package social

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/METANETSOFT/foxlogin-go/frontend"
	"github.com/METANETSOFT/foxlogin-go/internal/core"
)

// GoogleSignInURLInput is the input for GoogleSignInURL.
type GoogleSignInURLInput struct {
	// RedirectURI must be one of the application's redirect URLs.
	RedirectURI string
	// State is returned unchanged on the redirect URI. Keep it in the user's session and
	// compare it on return. Optional.
	State string
	// Country (ISO 3166-1 alpha-2) is used when Google sign-in creates a new user. Optional.
	Country string
}

// GoogleSignInURL returns the URL that starts Google sign-in; redirect the browser to it. Fox
// Login picks the Google app itself (its own, or the application's own when set up in the
// dashboard), so the URL is the same in both modes.
func GoogleSignInURL(fox *frontend.FoxLoginFrontend, in GoogleSignInURLInput) string {
	c := core.FrontendOf(fox)
	q := url.Values{}
	q.Set("publishable_key", c.Key())
	q.Set("redirect_uri", in.RedirectURI)
	if in.State != "" {
		q.Set("state", in.State)
	}
	if in.Country != "" {
		q.Set("country", in.Country)
	}
	return core.Relocate(c.Discovery().Current(), c.EntryHostNow()+"/v1/oauth/google/start?"+q.Encode())
}

// ExchangeGoogleCode exchanges the fox_code query parameter on the redirect URI for a session,
// with the same result as SignIn (signed in, MFARequired or MFASetupRequired). When the return
// carries fox_status=country_required or profile_required and fox_ticket instead, ask the user
// and call CompleteGoogleSignUp; fox_error means the sign-in did not finish. HandleRedirect
// does all of this from the redirect query.
//
// The code is exchanged at the entry host. Prefer ExchangeGoogleCodeInRegion with the
// fox_region query parameter: the code is issued by the user's region.
func ExchangeGoogleCode(ctx context.Context, fox *frontend.FoxLoginFrontend, code string) (*frontend.SignInResult, error) {
	return ExchangeGoogleCodeInRegion(ctx, fox, code, "")
}

// ExchangeGoogleCodeInRegion is ExchangeGoogleCode at the region that issued the code: pass
// the fox_region query parameter of the redirect URI ("eu", "tr"). An empty region uses the
// entry host.
func ExchangeGoogleCodeInRegion(ctx context.Context, fox *frontend.FoxLoginFrontend, code, region string) (*frontend.SignInResult, error) {
	c := core.FrontendOf(fox)
	host := c.EntryHost(ctx)
	if region != "" {
		host = c.HostOf(ctx, region)
	}
	return c.CompleteSignIn(ctx, host, "/v1/client/oauth/token", map[string]any{"code": code})
}

// HandleRedirect handles the query of the page a social sign-in (Google, Microsoft, GitHub,
// Apple) returns to (r.URL.Query()). It returns (nil, nil) when the query is not a social
// return (no fox_code, fox_status or fox_error); a magic-link return (fox_magic) is not
// handled here: see magiclink.HandleRedirect (the all-in-one foxlogin.Client.HandleRedirect
// handles both). When expectedState is not empty, a different state parameter fails with code
// invalid_state (400): keep the state passed to OAuthSignInURL / GoogleSignInURL in the user's
// session and pass it here. fox_error fails with an *Error carrying that code (e.g.
// "access_denied"). Otherwise the fox_code is exchanged at the region that issued it
// (fox_region), or the new user's next step is returned (country_required, profile_required).
func HandleRedirect(ctx context.Context, fox *frontend.FoxLoginFrontend, query url.Values, expectedState string) (*frontend.RedirectResult, error) {
	if !query.Has("fox_code") && !query.Has("fox_status") && !query.Has("fox_error") {
		return nil, nil
	}
	if expectedState != "" && query.Get("state") != expectedState {
		return nil, &frontend.Error{Status: 400, Code: "invalid_state", Message: "The sign-in did not start in this browser. Start again."}
	}
	if e := query.Get("fox_error"); e != "" {
		return nil, &frontend.Error{Status: 400, Code: e, Message: fmt.Sprintf("The sign-in did not finish (%s).", e), Retryable: e != "access_denied" && e != "email_not_verified"}
	}
	switch query.Get("fox_status") {
	case "country_required":
		return &frontend.RedirectResult{Status: "country_required", Ticket: query.Get("fox_ticket")}, nil
	case "profile_required":
		fields := []string{}
		for _, f := range strings.Split(query.Get("fox_fields"), ",") {
			if f != "" {
				fields = append(fields, f)
			}
		}
		return &frontend.RedirectResult{Status: "profile_required", Ticket: query.Get("fox_ticket"), Fields: fields, Country: query.Get("fox_country")}, nil
	}
	res, err := ExchangeGoogleCodeInRegion(ctx, fox, query.Get("fox_code"), query.Get("fox_region"))
	if err != nil {
		return nil, err
	}
	return &frontend.RedirectResult{Status: res.Status, SignIn: res}, nil
}

// CompleteGoogleSignUpInput is the payload for CompleteGoogleSignUp.
type CompleteGoogleSignUpInput struct {
	Ticket string // fox_ticket from the redirect URI
	// Country (ISO 3166-1 alpha-2) is needed unless the redirect carried one (fox_country).
	Country string
	// Profile holds the required fields from profile_required (and optional ones). Optional.
	Profile map[string]any
}

// CompleteGoogleSignUp creates a new Google user's account and signs in. Field errors
// (missing_field, invalid_field, field_taken) can be fixed and sent again with the same
// ticket. A non-empty Profile["phone"] string that is not an international number returns code
// invalid_field (Status 0, Details["field"] = "phone") before anything is sent.
func CompleteGoogleSignUp(ctx context.Context, fox *frontend.FoxLoginFrontend, in CompleteGoogleSignUpInput) (*frontend.SignInResult, error) {
	c := core.FrontendOf(fox)
	if err := core.CheckProfilePhone(in.Profile); err != nil {
		return nil, err
	}
	body := map[string]any{"ticket": in.Ticket}
	if in.Country != "" {
		body["country"] = in.Country
	}
	if in.Profile != nil {
		body["profile"] = in.Profile
	}
	return c.CompleteSignIn(ctx, c.EntryHost(ctx), "/v1/client/oauth/complete", body)
}

// OAuthSignInURLInput is the input for OAuthSignInURL.
type OAuthSignInURLInput struct {
	// Provider is "google", "microsoft", "github" or "apple".
	Provider string
	// RedirectURI is where the sign-in returns; it must be one of the application's redirect URLs.
	RedirectURI string
	// State is returned unchanged; keep it in the user's session and pass it to HandleRedirect.
	State string
	// Country is the user's country when your application already knows it. Optional.
	Country string
}

// OAuthSignInURL returns the URL that starts sign-in with a provider; redirect the browser to
// it. The return is handled by HandleRedirect, the same way for every provider. A provider
// other than google, microsoft, github and apple fails with invalid_provider (Status 0).
func OAuthSignInURL(fox *frontend.FoxLoginFrontend, in OAuthSignInURLInput) (string, error) {
	c := core.FrontendOf(fox)
	switch in.Provider {
	case "google", "microsoft", "github", "apple":
	default:
		return "", &frontend.Error{Status: 0, Code: "invalid_provider", Message: "Provider must be one of: google, microsoft, github, apple.", Details: map[string]any{"field": "provider"}}
	}
	q := url.Values{}
	q.Set("publishable_key", c.Key())
	q.Set("redirect_uri", in.RedirectURI)
	if in.State != "" {
		q.Set("state", in.State)
	}
	if in.Country != "" {
		q.Set("country", in.Country)
	}
	return core.Relocate(c.Discovery().Current(), c.EntryHostNow()+"/v1/oauth/"+in.Provider+"/start?"+q.Encode()), nil
}
