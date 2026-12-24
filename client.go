package foxlogin

import (
	"context"
	"net/url"

	"github.com/METANETSOFT/foxlogin-go/frontend"
	"github.com/METANETSOFT/foxlogin-go/frontend/hosted"
	"github.com/METANETSOFT/foxlogin-go/frontend/invitations"
	"github.com/METANETSOFT/foxlogin-go/frontend/magiclink"
	"github.com/METANETSOFT/foxlogin-go/frontend/mfa"
	"github.com/METANETSOFT/foxlogin-go/frontend/passkeys"
	"github.com/METANETSOFT/foxlogin-go/frontend/sms"
	"github.com/METANETSOFT/foxlogin-go/frontend/social"
)

// Client is the all-in-one end-user client of earlier versions: the frontend core
// (frontend.FoxLoginFrontend, embedded, so every core method is a method of Client) with every
// feature package as methods. It links every feature; an application that wants only what it
// uses imports github.com/METANETSOFT/foxlogin-go/frontend and the frontend/<feature> packages
// it needs. Pass c.FoxLoginFrontend to a feature package's functions.
type Client struct {
	*frontend.FoxLoginFrontend
}

// NewClient creates the end-user client (frontend.New with every feature as a method). It
// returns an *Error if PublishableKey does not look like "pk_live_<region>_...".
func NewClient(opts ClientOptions) (*Client, error) {
	f, err := frontend.New(opts)
	if err != nil {
		return nil, err
	}
	return &Client{FoxLoginFrontend: f}, nil
}

// HandleGoogleRedirect handles the query of the page a sign-in returns to (r.URL.Query()): a
// magic link (fox_magic, see magiclink.HandleRedirect; expectedState is not used, the link is
// bound to this client by its stored verifier), else a social sign-in (see
// social.HandleRedirect). It returns (nil, nil) when the query is neither.
func (c *Client) HandleGoogleRedirect(ctx context.Context, query url.Values, expectedState string) (*GoogleRedirectResult, error) {
	if query.Get("fox_magic") != "" {
		return magiclink.HandleRedirect(ctx, c.FoxLoginFrontend, query)
	}
	return social.HandleRedirect(ctx, c.FoxLoginFrontend, query, expectedState)
}

// HandleRedirect handles the query of the page a provider sign-in (Google, Microsoft, GitHub,
// Apple) or a magic link returns to. It is HandleGoogleRedirect under its general name: see
// there. A magic link (fox_magic) signs in with the verifier SendMagicLink stored; an
// application that keeps the verifier itself uses HandleMagicLinkRedirect.
func (c *Client) HandleRedirect(ctx context.Context, query url.Values, expectedState string) (*GoogleRedirectResult, error) {
	return c.HandleGoogleRedirect(ctx, query, expectedState)
}

// HandleMagicLinkRedirect is magiclink.HandleRedirectWithVerifier: for an application that
// keeps the verifier itself. It handles magic-link returns only.
func (c *Client) HandleMagicLinkRedirect(ctx context.Context, query url.Values, codeVerifier string) (*GoogleRedirectResult, error) {
	return magiclink.HandleRedirectWithVerifier(ctx, c.FoxLoginFrontend, query, codeVerifier)
}

// AcceptInvitation is invitations.Accept.
func (c *Client) AcceptInvitation(ctx context.Context, in AcceptInvitationInput) (*SignInResult, error) {
	return invitations.Accept(ctx, c.FoxLoginFrontend, in)
}

// CompleteGoogleSignUp is social.CompleteGoogleSignUp.
func (c *Client) CompleteGoogleSignUp(ctx context.Context, in CompleteGoogleSignUpInput) (*SignInResult, error) {
	return social.CompleteGoogleSignUp(ctx, c.FoxLoginFrontend, in)
}

// DeletePasskey is passkeys.Delete.
func (c *Client) DeletePasskey(ctx context.Context, id string) error {
	return passkeys.Delete(ctx, c.FoxLoginFrontend, id)
}

// DisableTotp is mfa.DisableTotp.
func (c *Client) DisableTotp(ctx context.Context, in DisableTotpInput) error {
	return mfa.DisableTotp(ctx, c.FoxLoginFrontend, in)
}

// EnableSmsMfa is mfa.EnableSms.
func (c *Client) EnableSmsMfa(ctx context.Context, in EnableSmsMfaInput) (*SmsMfaEnabled, error) {
	return mfa.EnableSms(ctx, c.FoxLoginFrontend, in)
}

// EnableTotp is mfa.EnableTotp.
func (c *Client) EnableTotp(ctx context.Context, in EnableTotpInput) (*TotpEnabled, error) {
	return mfa.EnableTotp(ctx, c.FoxLoginFrontend, in)
}

// ExchangeGoogleCode is social.ExchangeGoogleCode.
func (c *Client) ExchangeGoogleCode(ctx context.Context, code string) (*SignInResult, error) {
	return social.ExchangeGoogleCode(ctx, c.FoxLoginFrontend, code)
}

// ExchangeGoogleCodeInRegion is social.ExchangeGoogleCodeInRegion.
func (c *Client) ExchangeGoogleCodeInRegion(ctx context.Context, code, region string) (*SignInResult, error) {
	return social.ExchangeGoogleCodeInRegion(ctx, c.FoxLoginFrontend, code, region)
}

// ExchangeHostedCode is hosted.ExchangeCode.
func (c *Client) ExchangeHostedCode(ctx context.Context, in ExchangeHostedCodeInput) (*SignInResult, error) {
	return hosted.ExchangeCode(ctx, c.FoxLoginFrontend, in)
}

// FinishPasskeyMfa is passkeys.FinishMfa.
func (c *Client) FinishPasskeyMfa(ctx context.Context, in FinishPasskeyMfaInput) (*User, error) {
	return passkeys.FinishMfa(ctx, c.FoxLoginFrontend, in)
}

// FinishPasskeyRegistration is passkeys.FinishRegistration.
func (c *Client) FinishPasskeyRegistration(ctx context.Context, in FinishPasskeyRegistrationInput) (*Passkey, error) {
	return passkeys.FinishRegistration(ctx, c.FoxLoginFrontend, in)
}

// FinishPasskeySignIn is passkeys.FinishSignIn.
func (c *Client) FinishPasskeySignIn(ctx context.Context, in FinishPasskeyInput) (*SignInResult, error) {
	return passkeys.FinishSignIn(ctx, c.FoxLoginFrontend, in)
}

// GoogleSignInURL is social.GoogleSignInURL.
func (c *Client) GoogleSignInURL(in GoogleSignInURLInput) string {
	return social.GoogleSignInURL(c.FoxLoginFrontend, in)
}

// HandleHostedRedirect is hosted.HandleRedirect.
func (c *Client) HandleHostedRedirect(ctx context.Context, query url.Values, kept HostedRedirectInput) (*SignInResult, error) {
	return hosted.HandleRedirect(ctx, c.FoxLoginFrontend, query, kept)
}

// HostedSignInURL is hosted.SignInURL.
func (c *Client) HostedSignInURL(in HostedSignInURLInput) (string, error) {
	return hosted.SignInURL(c.FoxLoginFrontend, in)
}

// HostedSignOutURL is hosted.SignOutURL.
func (c *Client) HostedSignOutURL(ctx context.Context, in HostedSignOutURLInput) (string, error) {
	return hosted.SignOutURL(ctx, c.FoxLoginFrontend, in)
}

// ListPasskeys is passkeys.List.
func (c *Client) ListPasskeys(ctx context.Context) ([]Passkey, error) {
	return passkeys.List(ctx, c.FoxLoginFrontend)
}

// LookupInvitation is invitations.Lookup.
func (c *Client) LookupInvitation(ctx context.Context, token string) (*InvitationInfo, error) {
	return invitations.Lookup(ctx, c.FoxLoginFrontend, token)
}

// OAuthSignInURL is social.OAuthSignInURL.
func (c *Client) OAuthSignInURL(in OAuthSignInURLInput) (string, error) {
	return social.OAuthSignInURL(c.FoxLoginFrontend, in)
}

// RemoveSmsMfa is mfa.RemoveSms.
func (c *Client) RemoveSmsMfa(ctx context.Context, code string) error {
	return mfa.RemoveSms(ctx, c.FoxLoginFrontend, code)
}

// RenamePasskey is passkeys.Rename.
func (c *Client) RenamePasskey(ctx context.Context, id, name string) (*Passkey, error) {
	return passkeys.Rename(ctx, c.FoxLoginFrontend, id, name)
}

// SendMagicLink is magiclink.Send.
func (c *Client) SendMagicLink(ctx context.Context, in SendMagicLinkInput) (*SignUpResult, error) {
	return magiclink.Send(ctx, c.FoxLoginFrontend, in)
}

// SendMfaSmsCode is mfa.SendSignInSmsCode.
func (c *Client) SendMfaSmsCode(ctx context.Context, mfaToken string) (*SignUpResult, error) {
	return mfa.SendSignInSmsCode(ctx, c.FoxLoginFrontend, mfaToken)
}

// SendSmsCode is sms.SendCode.
func (c *Client) SendSmsCode(ctx context.Context, in SendSmsCodeInput) (*SignUpResult, error) {
	return sms.SendCode(ctx, c.FoxLoginFrontend, in)
}

// SendSmsMfaCode is mfa.SendSmsCode.
func (c *Client) SendSmsMfaCode(ctx context.Context) (*SignUpResult, error) {
	return mfa.SendSmsCode(ctx, c.FoxLoginFrontend)
}

// SetupSmsMfa is mfa.SetupSms.
func (c *Client) SetupSmsMfa(ctx context.Context, in SetupSmsMfaInput) (*SignUpResult, error) {
	return mfa.SetupSms(ctx, c.FoxLoginFrontend, in)
}

// SetupTotp is mfa.SetupTotp.
func (c *Client) SetupTotp(ctx context.Context, in SetupTotpInput) (*TotpSetup, error) {
	return mfa.SetupTotp(ctx, c.FoxLoginFrontend, in)
}

// SignInWithMagicLink is magiclink.SignIn.
func (c *Client) SignInWithMagicLink(ctx context.Context, in SignInWithMagicLinkInput) (*SignInResult, error) {
	return magiclink.SignIn(ctx, c.FoxLoginFrontend, in)
}

// SignInWithMagicLinkCode is magiclink.SignInWithCode.
func (c *Client) SignInWithMagicLinkCode(ctx context.Context, in SignInWithMagicLinkCodeInput) (*SignInResult, error) {
	return magiclink.SignInWithCode(ctx, c.FoxLoginFrontend, in)
}

// SignInWithSms is sms.SignIn.
func (c *Client) SignInWithSms(ctx context.Context, in SignInWithSmsInput) (*SignInResult, error) {
	return sms.SignIn(ctx, c.FoxLoginFrontend, in)
}

// StartPasskeyMfa is passkeys.StartMfa.
func (c *Client) StartPasskeyMfa(ctx context.Context, mfaToken string) (*PasskeyChallenge, error) {
	return passkeys.StartMfa(ctx, c.FoxLoginFrontend, mfaToken)
}

// StartPasskeyRegistration is passkeys.StartRegistration.
func (c *Client) StartPasskeyRegistration(ctx context.Context) (*PasskeyChallenge, error) {
	return passkeys.StartRegistration(ctx, c.FoxLoginFrontend)
}

// StartPasskeySignIn is passkeys.StartSignIn.
func (c *Client) StartPasskeySignIn(ctx context.Context) (*PasskeyChallenge, error) {
	return passkeys.StartSignIn(ctx, c.FoxLoginFrontend)
}

// StepUp is mfa.StepUp.
func (c *Client) StepUp(ctx context.Context, in StepUpInput) (*StepUpResult, error) {
	return mfa.StepUp(ctx, c.FoxLoginFrontend, in)
}
