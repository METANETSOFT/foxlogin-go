package foxlogin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// This file holds the calls added with SDK contract 0.10: sign-up in steps, password reset by
// link, step-up, invitations, more providers, magic links, SMS as a second factor, passkeys
// and the hosted pages.

var tokenRegion = regexp.MustCompile(`^[a-z]+_([a-z]{2})_`)

// hostOfToken returns the host of the region a token names ("prt_tr_…", "fit_eu_…"), or the
// entry host when the token names none.
func (c *Client) hostOfToken(ctx context.Context, token, prefix string) string {
	if strings.HasPrefix(token, prefix+"_") {
		if m := tokenRegion.FindStringSubmatch(token); m != nil {
			return c.hostOf(ctx, strings.ToUpper(m[1]))
		}
	}
	return c.entryHost(ctx)
}

// wrongRegionHost returns the host to retry at for a 409 wrong_region answer, or "".
func (c *Client) wrongRegionHost(err error) string {
	var fe *Error
	wrongHost, _ := detailString(err, "host")
	if !errors.As(err, &fe) || fe.Code != "wrong_region" || wrongHost == "" {
		return ""
	}
	region, _ := detailString(err, "region")
	if h, ok := c.hostOverrides[strings.ToUpper(region)]; ok {
		return h
	}
	return strings.TrimRight(wrongHost, "/")
}

// postFollowingRegion posts, following one wrong_region answer. It returns the host that
// answered.
func (c *Client) postFollowingRegion(ctx context.Context, host, path string, body, out any) (string, error) {
	err := c.postTo(ctx, host, path, body, out)
	if err == nil {
		return host, nil
	}
	next := c.wrongRegionHost(err)
	if next == "" {
		return "", err
	}
	if err := c.postTo(ctx, next, path, body, out); err != nil {
		return "", err
	}
	return next, nil
}

// authed performs a call for the signed-in user, at their region.
func (c *Client) authed(ctx context.Context, method, path string, body, out any) error {
	token, err := c.GetToken(ctx)
	if err != nil {
		return err
	}
	if token == "" {
		return &Error{Status: 401, Code: "signed_out", Message: "Sign in first."}
	}
	return c.atAccountHost(ctx, method, path, map[string]string{
		"X-Fox-Publishable-Key": c.key,
		"Authorization":         "Bearer " + token,
	}, body, out)
}

func (c *Client) mfaHost(mfaToken string) string {
	c.routeMu.Lock()
	defer c.routeMu.Unlock()
	if host := c.mfaHosts[mfaToken]; host != "" {
		return host
	}
	return c.entryHostNow()
}

// ---- sign-up in steps ----

// StartSignUpInput is the payload for StartSignUp.
type StartSignUpInput struct {
	Email   string
	Country string
}

// StartSignUp is step 1 of a sign-up in steps: it emails a code to the address. It always
// resolves to {Status: "verification_sent"}. The request goes to the region of Country (and
// follows one wrong_region answer). A malformed Email fails with invalid_email (Status 0)
// before anything is sent.
func (c *Client) StartSignUp(ctx context.Context, in StartSignUpInput) (*SignUpResult, error) {
	if !IsValidEmail(in.Email) {
		return nil, &Error{Status: 0, Code: "invalid_email", Message: "Enter a valid email address.", Details: map[string]any{"field": "email"}}
	}
	first := c.hostOf(ctx, c.RegionForCountry(ctx, in.Country))
	host, err := c.postFollowingRegion(ctx, first, "/v1/client/sign_up/start", map[string]any{"email": in.Email, "country": in.Country}, nil)
	if err != nil {
		return nil, err
	}
	c.routeMu.Lock()
	c.emailHosts[strings.ToLower(strings.TrimSpace(in.Email))] = host
	c.routeMu.Unlock()
	return &SignUpResult{Status: "verification_sent"}, nil
}

// CheckSignUpCodeInput is the payload for CheckSignUpCode.
type CheckSignUpCodeInput struct {
	Email string
	Code  string
}

// CheckSignUpCode is step 2: is the emailed code right? {Status: "code_valid"}. The code
// stays usable for CompleteSignUp.
func (c *Client) CheckSignUpCode(ctx context.Context, in CheckSignUpCodeInput) (*SignUpResult, error) {
	host, err := c.hostForEmail(ctx, in.Email)
	if err != nil {
		return nil, err
	}
	var out SignUpResult
	if err := c.postTo(ctx, host, "/v1/client/sign_up/code", map[string]any{"email": in.Email, "code": in.Code}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CompleteSignUpInput is the payload for CompleteSignUp. Name and Profile are optional.
type CompleteSignUpInput struct {
	Email    string
	Code     string
	Password string
	Name     string
	Profile  map[string]any
}

// CompleteSignUp is step 3: it creates the account with the code, the password and the
// profile, and signs in.
func (c *Client) CompleteSignUp(ctx context.Context, in CompleteSignUpInput) (*SignInResult, error) {
	if err := checkProfilePhone(in.Profile); err != nil {
		return nil, err
	}
	host, err := c.hostForEmail(ctx, in.Email)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"email": in.Email, "code": in.Code, "password": in.Password}
	if in.Name != "" {
		body["name"] = in.Name
	}
	if in.Profile != nil {
		body["profile"] = in.Profile
	}
	return c.completeSignIn(ctx, host, "/v1/client/sign_up/complete", body)
}

// ---- password reset by link ----

// CheckPasswordResetLink reports whether the token of a password reset link ("prt_…") is
// still usable: {Status: "valid"}. It is sent to the region the token names.
func (c *Client) CheckPasswordResetLink(ctx context.Context, token string) (*SignUpResult, error) {
	var out SignUpResult
	if err := c.postTo(ctx, c.hostOfToken(ctx, token, "prt"), "/v1/client/password_reset/link/check", map[string]any{"token": token}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ConfirmPasswordResetLinkInput is the payload for ConfirmPasswordResetLink.
type ConfirmPasswordResetLinkInput struct {
	Token    string
	Password string
}

// ConfirmPasswordResetLink sets the new password with the token of a reset link, ends all
// other sessions and signs in.
func (c *Client) ConfirmPasswordResetLink(ctx context.Context, in ConfirmPasswordResetLinkInput) (*SignInResult, error) {
	return c.completeSignIn(ctx, c.hostOfToken(ctx, in.Token, "prt"), "/v1/client/password_reset/link/confirm",
		map[string]any{"token": in.Token, "password": in.Password})
}

// ---- step-up ----

// StepUpInput is the payload for StepUp: exactly one of Password and Code.
type StepUpInput struct {
	Password string
	Code     string // a second-factor code (TOTP, recovery or SMS)
}

// StepUpResult carries the facts of the fresh access token.
type StepUpResult struct {
	AuthTime int64    `json:"auth_time"`
	AMR      []string `json:"amr"`
	MFA      bool     `json:"mfa"`
}

// StepUp has the signed-in user confirm it is them, with their password or a second-factor
// code. The stored access token is replaced with a fresh one whose auth_time (and mfa_time) is
// now; the refresh token stays. Your backend checks the facts with RequireFreshAuth.
func (c *Client) StepUp(ctx context.Context, in StepUpInput) (*StepUpResult, error) {
	if (in.Password == "") == (in.Code == "") {
		return nil, &Error{Status: 0, Code: "invalid_field", Message: "Pass exactly one of Password and Code."}
	}
	body := map[string]any{"code": in.Code}
	if in.Password != "" {
		body = map[string]any{"password": in.Password}
	}
	var r struct {
		SessionID   string `json:"session_id"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
		StepUpResult
	}
	if err := c.authed(ctx, http.MethodPost, "/v1/client/step_up", body, &r); err != nil {
		return nil, err
	}
	if err := c.replaceAccess(ctx, r.AccessToken, r.ExpiresIn, r.SessionID); err != nil {
		return nil, err
	}
	out := r.StepUpResult
	if out.AMR == nil {
		out.AMR = []string{}
	}
	return &out, nil
}

// replaceAccess stores the access token a step-up returned; the refresh token stays.
func (c *Client) replaceAccess(ctx context.Context, accessToken string, expiresIn int64, sessionID string) error {
	c.mu.Lock()
	if c.session == nil || accessToken == "" {
		c.mu.Unlock()
		return nil
	}
	next := *c.session
	next.AccessToken = accessToken
	next.ExpiresAt = time.Now().Add(time.Duration(expiresIn) * time.Second)
	if sessionID != "" {
		next.SessionID = sessionID
	}
	c.mu.Unlock()

	raw, err := json.Marshal(&next)
	if err != nil {
		return &Error{Status: 0, Code: "storage_error", Message: fmt.Sprintf("could not encode session: %v", err)}
	}
	if err := c.storage.Set(ctx, c.storageKey, string(raw)); err != nil {
		return &Error{Status: 0, Code: "storage_error", Message: fmt.Sprintf("could not write session storage: %v", err)}
	}
	c.mu.Lock()
	c.session = &next
	c.mu.Unlock()
	user := next.User
	c.emit(AuthState{SignedIn: true, User: &user})
	return nil
}

// ---- invitations ----

// LookupInvitation says what an invitation link ("fit_…" token) invites to: the application,
// the email, the country, the fields to fill in and whether a password is needed.
func (c *Client) LookupInvitation(ctx context.Context, token string) (*InvitationInfo, error) {
	var out InvitationInfo
	if _, err := c.postFollowingRegion(ctx, c.hostOfToken(ctx, token, "fit"), "/v1/client/invitations/lookup", map[string]any{"token": token}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AcceptInvitationInput is the payload for AcceptInvitation. Only Token is always required;
// LookupInvitation says whether a password is.
type AcceptInvitationInput struct {
	Token    string
	Password string
	Name     string
	Profile  map[string]any
}

// AcceptInvitation accepts an invitation: it creates the account (the email is already
// verified) and signs in.
func (c *Client) AcceptInvitation(ctx context.Context, in AcceptInvitationInput) (*SignInResult, error) {
	if err := checkProfilePhone(in.Profile); err != nil {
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
	res, err := c.completeSignIn(ctx, c.hostOfToken(ctx, in.Token, "fit"), "/v1/client/invitations/accept", body)
	if err != nil {
		if next := c.wrongRegionHost(err); next != "" {
			return c.completeSignIn(ctx, next, "/v1/client/invitations/accept", body)
		}
		return nil, err
	}
	return res, nil
}

// ---- providers and magic links ----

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
func (c *Client) OAuthSignInURL(in OAuthSignInURLInput) (string, error) {
	switch in.Provider {
	case "google", "microsoft", "github", "apple":
	default:
		return "", &Error{Status: 0, Code: "invalid_provider", Message: "Provider must be one of: google, microsoft, github, apple.", Details: map[string]any{"field": "provider"}}
	}
	q := url.Values{}
	q.Set("publishable_key", c.key)
	q.Set("redirect_uri", in.RedirectURI)
	if in.State != "" {
		q.Set("state", in.State)
	}
	if in.Country != "" {
		q.Set("country", in.Country)
	}
	return relocate(c.discovery.current(), c.entryHostNow()+"/v1/oauth/"+in.Provider+"/start?"+q.Encode()), nil
}

// HandleRedirect handles the query of the page a provider sign-in (Google, Microsoft, GitHub,
// Apple) or a magic link returns to. It is HandleGoogleRedirect under its general name: see
// there. A magic link (fox_magic) signs in without a state check, because the link may be
// opened in another browser than the one that asked for it.
func (c *Client) HandleRedirect(ctx context.Context, query url.Values, expectedState string) (*GoogleRedirectResult, error) {
	return c.HandleGoogleRedirect(ctx, query, expectedState)
}

// SendMagicLinkInput is the payload for SendMagicLink.
type SendMagicLinkInput struct {
	Email string
	// RedirectURI is the page of yours the link returns to (one of the application's redirect
	// URLs), with fox_magic and fox_region in the query.
	RedirectURI string
}

// SendMagicLink emails a sign-in link. It always resolves to {Status: "link_sent"}.
func (c *Client) SendMagicLink(ctx context.Context, in SendMagicLinkInput) (*SignUpResult, error) {
	host, err := c.hostForEmail(ctx, in.Email)
	if err != nil {
		return nil, err
	}
	var out SignUpResult
	if err := c.postTo(ctx, host, "/v1/client/sign_in/magic_link", map[string]any{"email": in.Email, "redirect_uri": in.RedirectURI}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SignInWithMagicLinkInput is the payload for SignInWithMagicLink.
type SignInWithMagicLinkInput struct {
	Token  string // the fox_magic query parameter
	Region string // the fox_region query parameter; optional
}

// SignInWithMagicLink signs in with the token of a magic link, at the region the link names.
// HandleRedirect does this for you.
func (c *Client) SignInWithMagicLink(ctx context.Context, in SignInWithMagicLinkInput) (*SignInResult, error) {
	host := c.entryHost(ctx)
	if in.Region != "" {
		host = c.hostOf(ctx, in.Region)
	}
	return c.completeSignIn(ctx, host, "/v1/client/sign_in/magic_link/verify", map[string]any{"token": in.Token})
}

// ---- SMS as a second factor ----

// SendMfaSmsCode texts the code during a sign-in that returned MFARequired with "sms" in
// Factors. Then call VerifyMfa with Factor "sms". It resolves to {Status: "code_sent"}.
func (c *Client) SendMfaSmsCode(ctx context.Context, mfaToken string) (*SignUpResult, error) {
	var out SignUpResult
	if err := c.postTo(ctx, c.mfaHost(mfaToken), "/v1/client/sign_in/mfa/sms", map[string]any{"mfa_token": mfaToken}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SetupSmsMfaInput is the payload for SetupSmsMfa.
type SetupSmsMfaInput struct {
	Phone string
	// MFAToken finishes a sign-in that returned MFASetupRequired. Empty for the signed-in user.
	MFAToken string
}

// SetupSmsMfa starts SMS two-factor setup: it texts a code to Phone. A malformed number fails
// with invalid_field (Status 0) before anything is sent.
func (c *Client) SetupSmsMfa(ctx context.Context, in SetupSmsMfaInput) (*SignUpResult, error) {
	phone, ok := NormalizePhone(in.Phone)
	if !ok {
		return nil, invalidPhone()
	}
	var out SignUpResult
	if err := c.mfaCall(ctx, "/v1/client/mfa/sms/setup", map[string]any{"phone": phone}, in.MFAToken, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// EnableSmsMfaInput is the payload for EnableSmsMfa.
type EnableSmsMfaInput struct {
	Code     string
	MFAToken string
}

// SmsMfaEnabled is the result of EnableSmsMfa.
type SmsMfaEnabled struct {
	Factor string // "sms"
	Phone  string
	// User is the signed-in user when MFAToken finished a waiting sign-in; nil otherwise.
	User *User
}

// EnableSmsMfa turns SMS two-factor on with the texted code. With MFAToken the waiting sign-in
// finishes too: the session is stored and User is set.
func (c *Client) EnableSmsMfa(ctx context.Context, in EnableSmsMfaInput) (*SmsMfaEnabled, error) {
	var r struct {
		Phone string `json:"phone"`
		User  *User  `json:"user"`
		TokenPair
	}
	if err := c.mfaCall(ctx, "/v1/client/mfa/sms/enable", map[string]any{"code": in.Code}, in.MFAToken, &r); err != nil {
		return nil, err
	}
	out := &SmsMfaEnabled{Factor: "sms", Phone: r.Phone}
	if in.MFAToken != "" && r.User != nil && r.AccessToken != "" {
		host := c.takeMfaHost(in.MFAToken)
		if err := c.save(ctx, *r.User, r.TokenPair, host); err != nil {
			return nil, err
		}
		u := *r.User
		out.User = &u
	}
	return out, nil
}

// SendSmsMfaCode texts a code to the signed-in user's two-factor phone (to remove the factor,
// or for StepUp).
func (c *Client) SendSmsMfaCode(ctx context.Context) (*SignUpResult, error) {
	var out SignUpResult
	if err := c.mfaCall(ctx, "/v1/client/mfa/sms/send", map[string]any{}, "", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RemoveSmsMfa turns SMS two-factor off for the signed-in user; it needs a current code.
func (c *Client) RemoveSmsMfa(ctx context.Context, code string) error {
	return c.mfaCall(ctx, "/v1/client/mfa/sms/remove", map[string]any{"code": code}, "", nil)
}

// ---- passkeys ----
//
// Go has no WebAuthn prompt. Hand PasskeyChallenge.Options (its "publicKey" member) to the
// browser (navigator.credentials.create / .get) and send the credential's toJSON() back as
// Credential.

// PasskeyChallenge is the start of a passkey ceremony.
type PasskeyChallenge struct {
	// PasskeyToken is sent back with the browser's answer. It works once, for 5 minutes.
	PasskeyToken string `json:"passkey_token"`
	// Options is the JSON object for the browser: {"publicKey": {...}}.
	Options   json.RawMessage `json:"options"`
	ExpiresIn int64           `json:"expires_in"`
}

// StartPasskeyRegistration is step 1 of the signed-in user adding a passkey: the creation
// options.
func (c *Client) StartPasskeyRegistration(ctx context.Context) (*PasskeyChallenge, error) {
	var out PasskeyChallenge
	if err := c.authed(ctx, http.MethodPost, "/v1/client/passkeys/register/start", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// FinishPasskeyRegistrationInput is the payload for FinishPasskeyRegistration.
type FinishPasskeyRegistrationInput struct {
	PasskeyToken string
	// Credential is the browser's answer: anything that marshals to the credential's JSON
	// (a json.RawMessage, a map, ...).
	Credential any
	Name       string // optional, e.g. "MacBook"
}

// FinishPasskeyRegistration is step 2: the browser's answer. It returns the new passkey.
func (c *Client) FinishPasskeyRegistration(ctx context.Context, in FinishPasskeyRegistrationInput) (*Passkey, error) {
	body := map[string]any{"passkey_token": in.PasskeyToken, "credential": in.Credential}
	if in.Name != "" {
		body["name"] = in.Name
	}
	var out Passkey
	if err := c.authed(ctx, http.MethodPost, "/v1/client/passkeys/register/finish", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListPasskeys lists the signed-in user's passkeys.
func (c *Client) ListPasskeys(ctx context.Context) ([]Passkey, error) {
	var out struct {
		Data []Passkey `json:"data"`
	}
	if err := c.authed(ctx, http.MethodGet, "/v1/client/passkeys", nil, &out); err != nil {
		return nil, err
	}
	if out.Data == nil {
		out.Data = []Passkey{}
	}
	return out.Data, nil
}

// RenamePasskey renames one of the signed-in user's passkeys.
func (c *Client) RenamePasskey(ctx context.Context, id, name string) (*Passkey, error) {
	var out Passkey
	if err := c.authed(ctx, http.MethodPatch, "/v1/client/passkeys/"+url.PathEscape(id), map[string]any{"name": name}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeletePasskey removes one of the signed-in user's passkeys.
func (c *Client) DeletePasskey(ctx context.Context, id string) error {
	return c.authed(ctx, http.MethodDelete, "/v1/client/passkeys/"+url.PathEscape(id), nil, nil)
}

// StartPasskeySignIn starts a sign-in with a passkey, with no email typed: the request
// options.
func (c *Client) StartPasskeySignIn(ctx context.Context) (*PasskeyChallenge, error) {
	var out PasskeyChallenge
	if err := c.post(ctx, "/v1/client/sign_in/passkey", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// FinishPasskeyInput is the payload for FinishPasskeySignIn.
type FinishPasskeyInput struct {
	PasskeyToken string
	Credential   any
}

// FinishPasskeySignIn sends the browser's answer and signs the user in.
func (c *Client) FinishPasskeySignIn(ctx context.Context, in FinishPasskeyInput) (*SignInResult, error) {
	return c.completeSignIn(ctx, c.entryHost(ctx), "/v1/client/sign_in/passkey/verify",
		map[string]any{"passkey_token": in.PasskeyToken, "credential": in.Credential})
}

// StartPasskeyMfa returns the request options for the user's passkey during a sign-in that
// returned MFARequired with "passkey" in Factors.
func (c *Client) StartPasskeyMfa(ctx context.Context, mfaToken string) (*PasskeyChallenge, error) {
	var out PasskeyChallenge
	if err := c.postTo(ctx, c.mfaHost(mfaToken), "/v1/client/sign_in/mfa/passkey", map[string]any{"mfa_token": mfaToken}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// FinishPasskeyMfaInput is the payload for FinishPasskeyMfa.
type FinishPasskeyMfaInput struct {
	MFAToken     string
	PasskeyToken string
	Credential   any
}

// FinishPasskeyMfa uses the passkey as the second factor: it finishes the sign-in, stores the
// session and returns the user.
func (c *Client) FinishPasskeyMfa(ctx context.Context, in FinishPasskeyMfaInput) (*User, error) {
	host := c.mfaHost(in.MFAToken)
	var s Session
	if err := c.postTo(ctx, host, "/v1/client/sign_in/mfa/passkey/verify", map[string]any{
		"mfa_token": in.MFAToken, "passkey_token": in.PasskeyToken, "credential": in.Credential,
	}, &s); err != nil {
		return nil, err
	}
	c.takeMfaHost(in.MFAToken)
	if err := c.save(ctx, s.User, s.TokenPair, host); err != nil {
		return nil, err
	}
	return &s.User, nil
}

// ---- hosted pages ----

// PKCE is a PKCE pair for the hosted pages.
type PKCE struct {
	// CodeVerifier is the secret half: keep it (e.g. in the visitor's server-side session)
	// until the return.
	CodeVerifier string
	// CodeChallenge is its S256 challenge, for HostedSignInURL.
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

// HostedSignInURLInput is the input for HostedSignInURL.
type HostedSignInURLInput struct {
	RedirectURI string
	// State is returned unchanged; keep it and pass it to HandleHostedRedirect. Required.
	State string
	// CodeChallenge comes from NewPKCE.
	CodeChallenge string
	Locale        string // "en", "tr" or "de"; optional
	// Page is "sign-in" (the default), "sign-up" or "reset-password".
	Page string
}

// HostedSignInURL returns the URL of a page Fox Login hosts for the application; redirect the
// browser to it. The page returns to RedirectURI with code, state and fox_region.
func (c *Client) HostedSignInURL(in HostedSignInURLInput) (string, error) {
	page := in.Page
	if page == "" {
		page = "sign-in"
	}
	if page != "sign-in" && page != "sign-up" && page != "reset-password" {
		return "", &Error{Status: 0, Code: "invalid_field", Message: "Page must be sign-in, sign-up or reset-password.", Details: map[string]any{"field": "page"}}
	}
	if in.State == "" {
		return "", &Error{Status: 0, Code: "invalid_state", Message: "State is required: keep it and compare it on return."}
	}
	q := url.Values{}
	q.Set("publishable_key", c.key)
	q.Set("redirect_uri", in.RedirectURI)
	q.Set("state", in.State)
	q.Set("code_challenge", in.CodeChallenge)
	q.Set("code_challenge_method", "S256")
	if in.Locale != "" {
		q.Set("locale", in.Locale)
	}
	return relocate(c.discovery.current(), c.entryHostNow()+"/hosted/"+page+"?"+q.Encode()), nil
}

// ExchangeHostedCodeInput is the payload for ExchangeHostedCode.
type ExchangeHostedCodeInput struct {
	Code         string
	CodeVerifier string
	RedirectURI  string
	Region       string // the fox_region query parameter; optional
}

// ExchangeHostedCode exchanges the code a hosted page returned for a session, at the region
// in fox_region. A refusal is invalid_grant (400) with Details["reason"].
func (c *Client) ExchangeHostedCode(ctx context.Context, in ExchangeHostedCodeInput) (*SignInResult, error) {
	host := c.entryHost(ctx)
	if in.Region != "" {
		host = c.hostOf(ctx, in.Region)
	}
	return c.completeSignIn(ctx, host, "/v1/client/hosted/token", map[string]any{
		"code": in.Code, "code_verifier": in.CodeVerifier, "redirect_uri": in.RedirectURI,
	})
}

// HostedRedirectInput is what you kept when you sent the browser to a hosted page.
type HostedRedirectInput struct {
	State        string
	CodeVerifier string
	RedirectURI  string
}

// HandleHostedRedirect handles the query of the page a hosted page returns to. It returns
// (nil, nil) when the query carries no code, fails with invalid_state (400) unless the state
// is the one you kept, and otherwise exchanges the code at fox_region and signs the user in.
func (c *Client) HandleHostedRedirect(ctx context.Context, query url.Values, kept HostedRedirectInput) (*SignInResult, error) {
	code := query.Get("code")
	if code == "" {
		return nil, nil
	}
	if kept.State == "" || subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(kept.State)) != 1 {
		return nil, &Error{Status: 400, Code: "invalid_state", Message: "The sign-in did not start in this browser. Start again."}
	}
	return c.ExchangeHostedCode(ctx, ExchangeHostedCodeInput{
		Code: code, CodeVerifier: kept.CodeVerifier, RedirectURI: kept.RedirectURI, Region: query.Get("fox_region"),
	})
}

// HostedSignOutURLInput is the input for HostedSignOutURL.
type HostedSignOutURLInput struct {
	RedirectURI string
	State       string // optional
	Locale      string // optional
}

// HostedSignOutURL returns the URL of the hosted sign-out page for the current session, at
// the user's region. It returns "" when nobody is signed in or the stored session has no id
// (sessions stored by an SDK older than 0.10).
func (c *Client) HostedSignOutURL(ctx context.Context, in HostedSignOutURLInput) (string, error) {
	if err := c.ensureLoaded(ctx); err != nil {
		return "", err
	}
	c.mu.Lock()
	s := c.session
	c.mu.Unlock()
	if s == nil || s.SessionID == "" {
		return "", nil
	}
	q := url.Values{}
	q.Set("publishable_key", c.key)
	q.Set("redirect_uri", in.RedirectURI)
	q.Set("session_id", s.SessionID)
	if in.State != "" {
		q.Set("state", in.State)
	}
	if in.Locale != "" {
		q.Set("locale", in.Locale)
	}
	return relocate(c.discovery.get(ctx, c.httpClient), c.sessionHost(ctx)+"/hosted/sign-out?"+q.Encode()), nil
}
