// Package invitations is accepting an invitation link ("fit_…" token), for the Fox Login
// frontend client. Import it only when the application invites users:
//
//	import "github.com/METANETSOFT/foxlogin-go/frontend/invitations"
//
//	info, err := invitations.Lookup(ctx, fox, token)
package invitations

import (
	"context"

	"github.com/METANETSOFT/foxlogin-go/frontend"
	"github.com/METANETSOFT/foxlogin-go/internal/core"
)

// Lookup says what an invitation link ("fit_…" token) invites to: the application,
// the email, the country, the fields to fill in and whether a password is needed.
func Lookup(ctx context.Context, fox *frontend.FoxLoginFrontend, token string) (*frontend.InvitationInfo, error) {
	c := core.FrontendOf(fox)
	var out frontend.InvitationInfo
	if _, err := c.PostFollowingRegion(ctx, c.HostOfToken(ctx, token, "fit"), "/v1/client/invitations/lookup", map[string]any{"token": token}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AcceptInput is the payload for Accept. Only Token is always required;
// Lookup says whether a password is.
type AcceptInput struct {
	Token    string
	Password string
	Name     string
	Profile  map[string]any
}

// Accept accepts an invitation: it creates the account (the email is already
// verified) and signs in.
func Accept(ctx context.Context, fox *frontend.FoxLoginFrontend, in AcceptInput) (*frontend.SignInResult, error) {
	c := core.FrontendOf(fox)
	if err := core.CheckProfilePhone(in.Profile); err != nil {
		return nil, err
	}
	body := map[string]any{"token": in.Token}
	if in.Password != "" {
		body["password"] = in.Password
	}
	if in.Name != "" {
		body["name"] = in.Name
	}
	if in.Profile != nil {
		body["profile"] = in.Profile
	}
	res, err := c.CompleteSignIn(ctx, c.HostOfToken(ctx, in.Token, "fit"), "/v1/client/invitations/accept", body)
	if err != nil {
		if next := c.WrongRegionHost(err); next != "" {
			return c.CompleteSignIn(ctx, next, "/v1/client/invitations/accept", body)
		}
		return nil, err
	}
	return res, nil
}
