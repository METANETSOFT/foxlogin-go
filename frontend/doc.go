// Package frontend is the Fox Login client for the frontend side: browser, mobile and desktop
// apps, and backends acting for one end user, with a publishable key ("pk_live_<region>_…").
//
//	import "github.com/METANETSOFT/foxlogin-go/frontend"
//
//	fox, err := frontend.New(frontend.Options{PublishableKey: "pk_live_eu_…"})
//	res, err := fox.SignIn(ctx, frontend.SignInInput{Email: email, Password: password})
//
// FoxLoginFrontend is the core: configuration, sign-up, password and email-code sign-in,
// password reset, VerifyMfa, tokens, profile and sign-out. Every other feature is its own
// package of functions that take the client, so a program that does not import one does not
// link it:
//
//	frontend/social       Google, Microsoft, GitHub, Apple; the social return page
//	frontend/magiclink    sign-in links by email
//	frontend/passkeys     passkeys (WebAuthn)
//	frontend/mfa          authenticator app, SMS second factor, step-up
//	frontend/sms          sign-in with an SMS code
//	frontend/hosted       the hosted sign-in pages
//	frontend/invitations  invitation links
//
// The server side (secret keys, the Management API, token verification) is
// github.com/METANETSOFT/foxlogin-go/server. The all-in-one foxlogin.Client of earlier
// versions (root package) is this client with every feature as a method.
package frontend
