// Package magiclink is sign-in by an emailed link for the Fox Login frontend client. Import
// it only when the application sends magic links:
//
//	import "github.com/METANETSOFT/foxlogin-go/frontend/magiclink"
//
//	_, err := magiclink.Send(ctx, fox, magiclink.SendInput{Email: email, RedirectURI: cb})
//	res, err := magiclink.HandleRedirect(ctx, fox, r.URL.Query()) // on the return page
package magiclink

import (
	"context"
	"net/url"

	"github.com/METANETSOFT/foxlogin-go/frontend"
	"github.com/METANETSOFT/foxlogin-go/internal/core"
)

// SendInput is the payload for Send.
type SendInput struct {
	Email string
	// RedirectURI is the page of yours the link returns to (one of the application's redirect
	// URLs), with fox_magic and fox_region in the query.
	RedirectURI string
}

// Send emails a sign-in link. It always resolves to {Status: "link_sent"}.
func Send(ctx context.Context, fox *frontend.FoxLoginFrontend, in SendInput) (*frontend.SignUpResult, error) {
	c := core.FrontendOf(fox)
	host, err := c.HostForEmail(ctx, in.Email)
	if err != nil {
		return nil, err
	}
	var out frontend.SignUpResult
	if err := c.PostTo(ctx, host, "/v1/client/sign_in/magic_link", map[string]any{"email": in.Email, "redirect_uri": in.RedirectURI}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SignInInput is the payload for SignIn.
type SignInInput struct {
	Token  string // the fox_magic query parameter
	Region string // the fox_region query parameter; optional
}

// SignIn signs in with the token of a magic link, at the region the link names.
// HandleRedirect does this for you.
func SignIn(ctx context.Context, fox *frontend.FoxLoginFrontend, in SignInInput) (*frontend.SignInResult, error) {
	c := core.FrontendOf(fox)
	host := c.EntryHost(ctx)
	if in.Region != "" {
		host = c.HostOf(ctx, in.Region)
	}
	return c.CompleteSignIn(ctx, host, "/v1/client/sign_in/magic_link/verify", map[string]any{"token": in.Token})
}

// HandleRedirect handles the query of the page a magic link returns to (r.URL.Query()). It
// returns (nil, nil) when the query carries no fox_magic (a social return is handled by
// social.HandleRedirect). The link signs in at the region it names (fox_region), without a
// state check: it may be opened in another browser than the one that asked for it.
func HandleRedirect(ctx context.Context, fox *frontend.FoxLoginFrontend, query url.Values) (*frontend.RedirectResult, error) {
	magic := query.Get("fox_magic")
	if magic == "" {
		return nil, nil
	}
	res, err := SignIn(ctx, fox, SignInInput{Token: magic, Region: query.Get("fox_region")})
	if err != nil {
		return nil, err
	}
	return &frontend.RedirectResult{Status: res.Status, SignIn: res}, nil
}
