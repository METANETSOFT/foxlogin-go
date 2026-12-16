// Package sms is sign-in with a code texted to the user's phone, for the Fox Login frontend
// client. Import it only when the application has SMS sign-in on:
//
//	import "github.com/METANETSOFT/foxlogin-go/frontend/sms"
//
//	_, err := sms.SendCode(ctx, fox, sms.SendCodeInput{Phone: "+905321234567"})
//	res, err := sms.SignIn(ctx, fox, sms.SignInInput{Phone: "+905321234567", Code: code})
package sms

import (
	"context"

	"github.com/METANETSOFT/foxlogin-go/frontend"
	"github.com/METANETSOFT/foxlogin-go/internal/core"
)

// SendCodeInput is the payload for SendCode.
type SendCodeInput struct {
	Phone string // international format, e.g. "+905321234567"
}

// SendCode is SMS sign-in, step 1: it sends a 6-digit code to the user with this phone
// number, at the region of that user (POST /v1/client/locate first, cached). It always resolves
// to {Status: "code_sent"}, also when no account has the number. Needs SMS sign-in turned on
// for the application. A phone number that is not an international number returns code
// invalid_field (Status 0, Details["field"] = "phone") before anything is sent.
func SendCode(ctx context.Context, fox *frontend.FoxLoginFrontend, in SendCodeInput) (*frontend.SignUpResult, error) {
	c := core.FrontendOf(fox)
	phone, ok := core.NormalizePhone(in.Phone)
	if !ok {
		return nil, core.InvalidPhone()
	}
	host, err := c.HostForPhone(ctx, phone)
	if err != nil {
		return nil, err
	}
	var out frontend.SignUpResult
	if err := c.PostTo(ctx, host, "/v1/client/sign_in/sms", map[string]any{"phone": phone}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SignInInput is the payload for SignIn.
type SignInInput struct {
	Phone string
	Code  string
}

// SignIn is SMS sign-in, step 2: the code from the SMS signs the user in (or asks for
// 2FA), at the same region as SendCode.
func SignIn(ctx context.Context, fox *frontend.FoxLoginFrontend, in SignInInput) (*frontend.SignInResult, error) {
	c := core.FrontendOf(fox)
	phone, ok := core.NormalizePhone(in.Phone)
	if !ok {
		phone = in.Phone
	}
	host, err := c.HostForPhone(ctx, phone)
	if err != nil {
		return nil, err
	}
	return c.CompleteSignIn(ctx, host, "/v1/client/sign_in/sms/verify", map[string]any{
		"phone": phone,
		"code":  in.Code,
	})
}
