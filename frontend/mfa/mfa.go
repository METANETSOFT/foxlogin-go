// Package mfa is two-factor authentication for the Fox Login frontend client: the
// authenticator app (TOTP), SMS as a second factor, and step-up. Entering the code of a
// waiting sign-in is in the core client (FoxLoginFrontend.VerifyMfa); this package sets the
// factors up and handles step-up. Import it only when the application uses it:
//
//	import "github.com/METANETSOFT/foxlogin-go/frontend/mfa"
//
//	setup, err := mfa.SetupTotp(ctx, fox, mfa.SetupTotpInput{})
package mfa

import (
	"context"
	"net/http"

	"github.com/METANETSOFT/foxlogin-go/frontend"
	"github.com/METANETSOFT/foxlogin-go/internal/core"
)

// SetupTotpInput is the payload for SetupTotp.
type SetupTotpInput struct {
	// MFAToken from a mfa_setup_required sign-in. Leave empty for the signed-in user.
	MFAToken string
}

// TotpSetup is the result of SetupTotp.
type TotpSetup struct {
	Secret string `json:"secret"`
	// OtpauthURL is an otpauth:// URL to show as a QR code.
	OtpauthURL string `json:"otpauth_url"`
}

// SetupTotp starts two-factor setup and returns the secret and an otpauth:// URL to show as a
// QR code. For the signed-in user (access token), or with MFAToken from mfa_setup_required
// during a sign-in in an application that requires 2FA. Not active until EnableTotp. Signed out
// without MFAToken it returns code signed_out (401).
func SetupTotp(ctx context.Context, fox *frontend.FoxLoginFrontend, in SetupTotpInput) (*TotpSetup, error) {
	c := core.FrontendOf(fox)
	var out TotpSetup
	if err := c.MfaCall(ctx, "/v1/client/mfa/totp/setup", map[string]any{}, in.MFAToken, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// EnableTotpInput is the payload for EnableTotp.
type EnableTotpInput struct {
	Code string // the first code from the authenticator app
	// MFAToken from a mfa_setup_required sign-in. Leave empty for the signed-in user.
	MFAToken string
}

// TotpEnabled is the result of EnableTotp.
type TotpEnabled struct {
	// RecoveryCodes are one-time recovery codes; show them once. Empty when the application
	// turned them off.
	RecoveryCodes []string
	// User is the signed-in user when EnableTotp finished a sign-in (with MFAToken), else nil.
	User *frontend.User
	// RequirementsPending is true when the finished sign-in still has requirements: nothing
	// is stored as a session and FoxLoginFrontend.PendingRequirements says what is owed.
	RequirementsPending bool
}

// EnableTotp turns 2FA on with the first code from the authenticator app. With MFAToken the
// waiting sign-in finishes too: the session is stored (like VerifyMfa) and User is set.
func EnableTotp(ctx context.Context, fox *frontend.FoxLoginFrontend, in EnableTotpInput) (*TotpEnabled, error) {
	c := core.FrontendOf(fox)
	var r struct {
		RecoveryCodes []string       `json:"recovery_codes"`
		User          *frontend.User `json:"user"`
		frontend.TokenPair
	}
	if err := c.MfaCall(ctx, "/v1/client/mfa/totp/enable", map[string]any{"code": in.Code}, in.MFAToken, &r); err != nil {
		return nil, err
	}
	out := &TotpEnabled{RecoveryCodes: r.RecoveryCodes}
	if out.RecoveryCodes == nil {
		out.RecoveryCodes = []string{}
	}
	if in.MFAToken != "" && r.User != nil && r.AccessToken != "" {
		host := c.TakeMfaHost(in.MFAToken)
		if err := c.Save(ctx, *r.User, r.TokenPair, host); err != nil {
			if !core.HasCode(err, core.CodeRequirementsPending) {
				return nil, err
			}
			out.RequirementsPending = true
			return out, nil
		}
		u := *r.User
		out.User = &u
	}
	return out, nil
}

// DisableTotpInput is the payload for DisableTotp.
type DisableTotpInput struct {
	Code string // a current TOTP code or a recovery code
}

// DisableTotp turns 2FA off for the signed-in user. It returns code signed_out (401) when no
// one is signed in.
func DisableTotp(ctx context.Context, fox *frontend.FoxLoginFrontend, in DisableTotpInput) error {
	c := core.FrontendOf(fox)
	return c.MfaCall(ctx, "/v1/client/mfa/totp/disable", map[string]any{"code": in.Code}, "", nil)
}

// SendSignInSmsCode texts the code during a sign-in that returned MFARequired with "sms" in
// Factors. Then call VerifyMfa with Factor "sms". It resolves to {Status: "code_sent"}.
func SendSignInSmsCode(ctx context.Context, fox *frontend.FoxLoginFrontend, mfaToken string) (*frontend.SignUpResult, error) {
	c := core.FrontendOf(fox)
	var out frontend.SignUpResult
	if err := c.PostTo(ctx, c.MfaHost(mfaToken), "/v1/client/sign_in/mfa/sms", map[string]any{"mfa_token": mfaToken}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SetupSmsInput is the payload for SetupSms.
type SetupSmsInput struct {
	Phone string
	// MFAToken finishes a sign-in that returned MFASetupRequired. Empty for the signed-in user.
	MFAToken string
}

// SetupSms starts SMS two-factor setup: it texts a code to Phone. A malformed number fails
// with invalid_field (Status 0) before anything is sent.
func SetupSms(ctx context.Context, fox *frontend.FoxLoginFrontend, in SetupSmsInput) (*frontend.SignUpResult, error) {
	c := core.FrontendOf(fox)
	phone, ok := core.NormalizePhone(in.Phone)
	if !ok {
		return nil, core.InvalidPhone()
	}
	var out frontend.SignUpResult
	if err := c.MfaCall(ctx, "/v1/client/mfa/sms/setup", map[string]any{"phone": phone}, in.MFAToken, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// EnableSmsInput is the payload for EnableSms.
type EnableSmsInput struct {
	Code     string
	MFAToken string
}

// SmsEnabled is the result of EnableSms.
type SmsEnabled struct {
	Factor string // "sms"
	Phone  string
	// User is the signed-in user when MFAToken finished a waiting sign-in; nil otherwise.
	User *frontend.User
	// RequirementsPending is true when the finished sign-in still has requirements (see
	// TotpEnabled.RequirementsPending).
	RequirementsPending bool
}

// EnableSms turns SMS two-factor on with the texted code. With MFAToken the waiting sign-in
// finishes too: the session is stored and User is set.
func EnableSms(ctx context.Context, fox *frontend.FoxLoginFrontend, in EnableSmsInput) (*SmsEnabled, error) {
	c := core.FrontendOf(fox)
	var r struct {
		Phone string         `json:"phone"`
		User  *frontend.User `json:"user"`
		frontend.TokenPair
	}
	if err := c.MfaCall(ctx, "/v1/client/mfa/sms/enable", map[string]any{"code": in.Code}, in.MFAToken, &r); err != nil {
		return nil, err
	}
	out := &SmsEnabled{Factor: "sms", Phone: r.Phone}
	if in.MFAToken != "" && r.User != nil && r.AccessToken != "" {
		host := c.TakeMfaHost(in.MFAToken)
		if err := c.Save(ctx, *r.User, r.TokenPair, host); err != nil {
			if !core.HasCode(err, core.CodeRequirementsPending) {
				return nil, err
			}
			out.RequirementsPending = true
			return out, nil
		}
		u := *r.User
		out.User = &u
	}
	return out, nil
}

// SendSmsCode texts a code to the signed-in user's two-factor phone (to remove the factor,
// or for StepUp).
func SendSmsCode(ctx context.Context, fox *frontend.FoxLoginFrontend) (*frontend.SignUpResult, error) {
	c := core.FrontendOf(fox)
	var out frontend.SignUpResult
	if err := c.MfaCall(ctx, "/v1/client/mfa/sms/send", map[string]any{}, "", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RemoveSms turns SMS two-factor off for the signed-in user; it needs a current code.
func RemoveSms(ctx context.Context, fox *frontend.FoxLoginFrontend, code string) error {
	c := core.FrontendOf(fox)
	return c.MfaCall(ctx, "/v1/client/mfa/sms/remove", map[string]any{"code": code}, "", nil)
}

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
func StepUp(ctx context.Context, fox *frontend.FoxLoginFrontend, in StepUpInput) (*StepUpResult, error) {
	c := core.FrontendOf(fox)
	if (in.Password == "") == (in.Code == "") {
		return nil, &frontend.Error{Status: 0, Code: "invalid_field", Message: "Pass exactly one of Password and Code."}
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
	if err := c.Authed(ctx, http.MethodPost, "/v1/client/step_up", body, &r); err != nil {
		return nil, err
	}
	if err := c.ReplaceAccess(ctx, r.AccessToken, r.ExpiresIn, r.SessionID); err != nil {
		return nil, err
	}
	out := r.StepUpResult
	if out.AMR == nil {
		out.AMR = []string{}
	}
	return &out, nil
}
