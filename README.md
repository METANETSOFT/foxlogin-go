# foxlogin-go

Go SDK for [Fox Login](https://foxlogin.app): end-user sign-up/sign-in sessions, server-side
token verification, and a management (admin) API client. Follows SDK contract 0.11.

An AI agent can start without a key: the MCP server at `https://api.foxlogin.app/mcp` has the
tool `create_account`, which opens an organization; a person claims it later (see
`admin.Organization.ClaimLink`).

## Install

```sh
go get github.com/METANETSOFT/foxlogin-go
```

Requires Go 1.22+.

## Two entry points: frontend and server

The SDK has two sides, so you (and an AI agent) see at the import which side code is for:

| Import | For | Main type |
|---|---|---|
| `github.com/METANETSOFT/foxlogin-go/frontend` | browser, mobile, desktop, CLI, a backend acting for one end user; **publishable** key (`pk_live_…`) | `frontend.FoxLoginFrontend` (`frontend.New`) |
| `github.com/METANETSOFT/foxlogin-go/server` | backend only; **secret** key (`sk_live_…`) or organization key (`fk_live_…`) | `server.FoxLoginServer` (`server.New`; `AdminClient` / `NewAdminClient` are its earlier names) and `server.VerifyToken` |
| `github.com/METANETSOFT/foxlogin-go/nethttp` | backend; net/http middleware (stdlib only) | `nethttp.RequireAuth`, `RequireLabel`, `User` |
| `github.com/METANETSOFT/foxlogin-go/gin`, `…/echo` | backend; **separate Go modules** for Gin and Echo v4 | `foxgin.RequireAuth`, `foxecho.RequireAuth` |

`FoxLoginFrontend` is the core: configuration, sign-up (in one call and in steps), password and
email-code sign-in, password reset, the second sign-in step with a code (`VerifyMfa`), tokens
and refresh, profile, sign-out, locating a user's region and the discovery document. Every
other feature is its own package of functions that take the core client. A program that does
not import a feature package does not link it (`go list -deps` of a program that imports only
`frontend` lists no feature package, no `server` and neither JWT library):

| Feature package | What | Functions |
|---|---|---|
| `frontend/social` | Google, Microsoft, GitHub, Apple; the social return page | `OAuthSignInURL`, `GoogleSignInURL`, `HandleRedirect`, `ExchangeGoogleCodeInRegion`, `CompleteGoogleSignUp` |
| `frontend/magiclink` | sign-in links by email | `Send`, `SignIn`, `SignInWithCode`, `HandleRedirect`, `HandleRedirectWithVerifier` |
| `frontend/passkeys` | passkeys (WebAuthn) | `StartRegistration`, `FinishRegistration`, `List`, `Rename`, `Delete`, `StartSignIn`, `FinishSignIn`, `StartMfa`, `FinishMfa` |
| `frontend/mfa` | authenticator app, SMS second factor, step-up | `SetupTotp`, `EnableTotp`, `DisableTotp`, `SendSignInSmsCode`, `SetupSms`, `EnableSms`, `SendSmsCode`, `RemoveSms`, `StepUp` |
| `frontend/sms` | sign-in with an SMS code | `SendCode`, `SignIn` |
| `frontend/hosted` | the hosted sign-in pages | `SignInURL`, `ExchangeCode`, `HandleRedirect`, `SignOutURL` |
| `frontend/invitations` | invitation links | `Lookup`, `Accept` |

`social.HandleRedirect` handles social returns only and `magiclink.HandleRedirect` magic-link
returns only; the all-in-one `Client.HandleRedirect` handles both.

```go
import (
	"github.com/METANETSOFT/foxlogin-go/frontend"
	"github.com/METANETSOFT/foxlogin-go/frontend/passkeys" // only if you use passkeys
)

fox, err := frontend.New(frontend.Options{PublishableKey: "pk_live_eu_abc123"})
res, err := fox.SignIn(ctx, frontend.SignInInput{Email: "a@b.com", Password: "s3cret!"})
keys, err := passkeys.List(ctx, fox)
```

```go
import "github.com/METANETSOFT/foxlogin-go/server"

srv, err := server.New(server.Options{SecretKey: os.Getenv("FOXLOGIN_SECRET_KEY")})
user, err := srv.Users.Get(ctx, "app_…", "usr_eu_…")
claims, err := server.VerifyToken(ctx, accessToken, server.VerifyOptions{ApplicationID: "app_…"})
```

The all-in-one package `github.com/METANETSOFT/foxlogin-go` stays: `foxlogin.Client` is the
frontend core with every feature as a method (it links every feature), and every earlier name
(`NewClient`, `NewAdminClient`, `VerifyToken`, the input types, ...) is the same type or
function as in `frontend`, `frontend/<feature>` or `server`. The examples below use it; each
method names its feature package in its documentation.

## Client quick start

Use the client part wherever your users sign in — a backend session handler, a desktop app, a
CLI — with your **publishable** key (`pk_live_...`). The region is parsed from the key; you
never pass a region yourself.

```go
client, err := foxlogin.NewClient(foxlogin.ClientOptions{
	PublishableKey: "pk_live_eu_abc123",
})
if err != nil {
	log.Fatal(err)
}

ctx := context.Background()
if _, err := client.SignUp(ctx, foxlogin.SignUpInput{
	Email: "a@b.com", Password: "s3cret!", Country: "DE",
}); err != nil {
	log.Fatal(err) // always resolves to "verification_sent" on success
}

result, err := client.VerifySignUp(ctx, foxlogin.VerifySignUpInput{Email: "a@b.com", Code: "123456"})
if err != nil {
	log.Fatal(err)
}
if result.MFARequired {
	code := promptForCode() // from the app's UI
	user, err := client.VerifyMfa(ctx, foxlogin.VerifyMfaInput{MFAToken: result.MFAToken, Code: code})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("signed in as", user.Email)
} else {
	fmt.Println("signed in as", result.User.Email)
}

// Later, anywhere in the app:
token, err := client.GetToken(ctx) // refreshes automatically; "" when signed out
```

`SignIn`, `VerifySignUp`, `SignInWithCode`, `SignInWithSms`, `ConfirmPasswordReset` and the
Google calls all return a `*foxlogin.SignInResult` with this same shape. `Status` is
`"signed_in"` (`User` is set and the session stored), `"mfa_required"` (`MFARequired` is true
and `MFAToken` holds the token to pass to `VerifyMfa`) or `"mfa_setup_required"`
(`MFASetupRequired` is true: the application requires 2FA and the user has none yet, see
[Two-factor authentication](#two-factor-authentication)). Nothing is stored until the sign-in
finishes.

Passwordless sign-in and password reset follow the same pattern:

```go
client.SendSignInCode(ctx, foxlogin.SendSignInCodeInput{Email: "a@b.com"})       // always "code_sent"
result, err := client.SignInWithCode(ctx, foxlogin.SignInWithCodeInput{Email: "a@b.com", Code: "123456"})

client.StartPasswordReset(ctx, foxlogin.StartPasswordResetInput{Email: "a@b.com"}) // always "code_sent"
result, err = client.ConfirmPasswordReset(ctx, foxlogin.ConfirmPasswordResetInput{
	Email: "a@b.com", Code: "654321", Password: "new-s3cret!",
})
```

### Sign in with an email, a phone number or a username

A user can have an email, a phone number (E.164) and a username, and any of them may be
missing: `User.Email`, `User.Phone` and `User.Username` are `*string` (`nil` when the user has
none), and `User.Identifiers` lists them with `Verified`, `Primary` and `State`.
`user.EmailAddress()` returns the email or `""`. `GetAppConfig` tells you which identifiers the
application uses (`cfg.Identifiers`: `Email`, `Phone`, `Username` are `"off"`, `"optional"` or
`"required"`, plus `DefaultCallingCode`).

Pass what the user typed as `Identifier`. The client reads it like the server does: with `@`
it is an email; digits (spaces, `-`, `(`, `)` and `.` ignored) starting with `+` are a phone
number; with the application's `DefaultCallingCode`, a national number (`0532 123 45 67`) or
`00…` is a phone number too; anything else is a username. It then sends the sign-in to the
user's region (`POST /v1/client/locate`, cached).

```go
result, err := client.SignIn(ctx, foxlogin.SignInInput{Identifier: typed, Password: password})

kind, value := foxlogin.IdentifierKind("0532 123 45 67", "90") // "phone", "+905321234567"

// Codes by email or SMS, to whichever identifier was typed:
client.SendSignInCode(ctx, foxlogin.SendSignInCodeInput{Identifier: typed})
result, err = client.SignInWithCode(ctx, foxlogin.SignInWithCodeInput{Identifier: typed, Code: code})

// Password reset by email or phone:
client.StartPasswordReset(ctx, foxlogin.StartPasswordResetInput{Identifier: typed})
```

`Email` keeps working and still sends `email`. A wrong or unknown identifier answers like a
wrong password (`401 invalid_credentials`).

### Sign up with an email, a phone number or a username

`SignUpInput.Email` is no longer required: give any identifier the application uses. A code
goes to the email or the phone (`res.Channel` is `"email"` or `"phone"`); a username alone,
with no code to check, signs in at once (`res.SignIn`). Without any identifier `SignUp` returns
`missing_identifier` before sending anything. `Password` is sent only when set.

```go
res, err := client.SignUp(ctx, foxlogin.SignUpInput{Phone: "+905321234567", Password: pw, Country: "TR"})
if res.Status == "verification_sent" { // res.Channel == "phone"
	result, err = client.VerifySignUp(ctx, foxlogin.VerifySignUpInput{Phone: "+905321234567", Code: code})
}

res, err = client.SignUp(ctx, foxlogin.SignUpInput{Username: "ece_k", Password: pw, Country: "TR"})
if res.SignIn != nil { // signed in (or res.SignIn.Status == "requirements", see below)
}
```

Guest accounts: there is no client-side guest sign-up. Your server creates an ordinary username
account with the secret key (`admin.Users.Create` with `Username`, `Password`, `Country`; see
"Server quick start"), and the app signs in with that username and password.

Users cannot choose labels at sign-up: labels are set by your backend (see "Let users choose a
label" below).

### Requirements: finish what the application asks for

When the application later makes a field or an identifier required, or an identifier must be
verified, sign-in answers `Status == "requirements"` instead of `"signed_in"`. The user is not
signed in: the restricted token is never stored as a session, `GetToken` returns `""`, and your
API refuses it (`VerifyToken` returns `403 requirements_pending`). Show what is missing, then
call `CompleteRequirements`.

```go
if result.Status == "requirements" {
	// result.Requirements: "data_required", "identifier_required", "verification_required"
	// result.RequirementDetails: Fields, Identifiers, Verify [{ID, Kind, Value}]
	p := client.PendingRequirements() // User, Requirements, Details, Token, ExpiresAt

	// While pending, these use the requirements token:
	client.UpdateProfile(ctx, foxlogin.UpdateProfileInput{Name: &name})
	client.StartIdentifierChange(ctx, foxlogin.StartIdentifierChangeInput{Action: foxlogin.IdentifierActionAdd, Kind: "email", Value: email})

	result, err = client.CompleteRequirements(ctx)
	// "signed_in", or "requirements" again with what is still missing.
}
```

A refresh that comes back restricted signs the user out of the full session and returns a
`requirements_pending` error; `PendingRequirements()` then holds the new state.

### Users manage their identifiers

Adding, changing or removing an email, phone or username goes through a change with steps: a
strong factor (`factor`: TOTP, passkey or recovery code; SMS / email codes never count), then for
an email or phone add/change a code to the new value (`new_code`). Deleting, or adding/changing a
username, needs the factor only. No code goes to the old value. The server says which steps the
change needs.

```go
list, err := client.ListIdentifiers(ctx) // Identifiers, Factors{TOTP, Passkey, RecoveryCodes}, Frozen

ch, err := client.StartIdentifierChange(ctx, foxlogin.StartIdentifierChangeInput{
	Action: foxlogin.IdentifierActionChange, Kind: "phone", IdentifierID: "idn_1", Value: "+905329999999",
})
if !ch.StepDone(foxlogin.StepFactor) {
	ch, err = client.SubmitFactor(ctx, ch.ID, foxlogin.StrongFactorInput{TOTP: totp})
	// or PasskeyOptionsForChange + StrongFactorInput{PasskeyToken, Credential}, or {RecoveryCode}
}
done, err := client.ConfirmIdentifierChange(ctx, ch.ID, newCode) // updates the stored user

client.ResendIdentifierChangeCode(ctx, ch.ID)
client.CancelIdentifierChange(ctx, ch.ID)
client.MakeIdentifierPrimary(ctx, "idn_2")

// From the "this wasn't me" link of the notice sent to the old identifier (no sign-in needed):
d, err := client.DisputeIdentifierChange(ctx, token) // freezes identifier changes
client.RestoreIdentifierDispute(ctx, d.ID, foxlogin.StrongFactorInput{RecoveryCode: code})
```

Errors to expect: `strong_factor_required` (`err.(*foxlogin.Error).Factors()` lists the
factors), `identifier_taken`, `last_identifier`, `required_identifier`, `identifiers_frozen`
(423), `plan_limit` (402). `UpdateProfile` refuses an email, phone or username change with
`409 identifier_change_2fa_required` (`Details["field"]`, `Details["factors"]` — the strong
factors the account has, empty means set one up first — and `Details["steps"]`
`["factor", "new_code"]`): use the identifier change instead. `SubmitOldCode` is deprecated:
only changes started before 2026-12-15 carry an `old_code` step.

### Where users are stored

You never pick a region. Each user is stored in the region of the country they choose at
sign-up (Türkiye → TR, every other country → EU), and the client sends every call to the right
place: sign-up to the country's region, sign-in and codes to the region that has the address,
every call after sign-in (refresh, sign-out, profile, 2FA, step-up, passkeys, SMS) to the region the account lives in (`AccountHost(ctx)` names its host). Your code is the same for
every user. `client.RegionForCountry(ctx, "TR")` tells you the region; for tests or
self-hosting, `ClientOptions.RegionHosts` overrides the host of a region
(`map[string]string{"EU": "http://localhost:8081", "TR": "http://localhost:8082"}`).

### Check input before sending

```go
foxlogin.IsValidEmail("ayse@anka.com.tr")    // true
foxlogin.NormalizePhone("+90 532 123 45 67") // "+905321234567", true (the country code is required)
foxlogin.IsValidPhone("0532 123 45 67")      // false
foxlogin.IsValidUsername("ece_k")            // true

a, err := client.CheckAvailability(ctx, foxlogin.CheckAvailabilityInput{Field: "username", Value: "ece"})
// a.Available, a.Value (normalised)
```

`CheckAvailability` works for usernames and phone numbers (unique in the application across all
regions). Email addresses are never checked this way, so nobody can find out which addresses
have accounts. `SignUp` rejects a malformed email (`invalid_email`) or phone (`invalid_field`)
before sending anything.

### Users edit their profile

```go
me, err := client.GetProfile(ctx)
name := "Ece"
me, err = client.UpdateProfile(ctx, foxlogin.UpdateProfileInput{
	Name:    &name,
	Profile: map[string]any{"username": "ece"}, // only "user can edit" fields
})
```

Errors: `signed_out` (401), `field_not_editable` / `missing_field` / `invalid_field` (400),
`field_taken` (409); `Details["field"]` names the field.

`NewClient` defaults to in-memory session storage. Implement `foxlogin.SessionStorage` to
persist the session (Keychain, Android Keystore, an encrypted file, ...), and pass it as
`ClientOptions.Storage`.

### Sign in with Google

`state` and PKCE are mandatory. A client that serves one user (desktop app, command line) can leave
both to the SDK (set neither `State` nor `CodeChallenge`, and call `HandleRedirect(ctx, query, "")`
on the same client or storage). A return that cannot be checked fails with `invalid_state`.

```go
// Sign-in page: redirect the browser (the redirect URI must be listed under Redirect URLs).
// A web backend keeps state and the PKCE verifier in each visitor's own session.
state := randomState()
pkce, err := frontend.NewPKCE()
// session: state, pkce.CodeVerifier
http.Redirect(w, r, fox.GoogleSignInURL(foxlogin.GoogleSignInURLInput{
	RedirectURI: "https://your.app/auth/callback",
	State:         state,
	CodeChallenge: pkce.CodeChallenge,
}), http.StatusFound)

// https://your.app/auth/callback
res, err := social.HandleRedirectWithVerifier(ctx, fox.FoxLoginFrontend, r.URL.Query(), stateFromSession, verifierFromSession)
// res == nil: not a Fox Login return. err: invalid_state, or the fox_error code ("access_denied").
switch res.Status {
case "signed_in", "mfa_required", "mfa_setup_required":
	// res.SignIn; the code was exchanged at the user's region (fox_region)
case "country_required":
	_, err = fox.CompleteGoogleSignUp(ctx, foxlogin.CompleteGoogleSignUpInput{
		Ticket: res.Ticket, Country: "TR", // ask the user
	})
case "profile_required":
	// The application requires fields Google doesn't give (res.Fields, e.g. ["username"]).
	// Ask for them (and the country when res.Country is ""); fix errors and send again.
	_, err = fox.CompleteGoogleSignUp(ctx, foxlogin.CompleteGoogleSignUpInput{
		Ticket: res.Ticket, Country: res.Country, Profile: map[string]any{"username": "ada"},
	})
}
```

`CompleteGoogleSignUp` rejects a malformed `Profile["phone"]` (`invalid_field`) before sending.
`ExchangeGoogleCodeInRegion(ctx, q.Get("fox_code"), q.Get("fox_region"))` remains available if
you read the query yourself.

Whether Google shows Fox Login's app or your own Google app is set in the dashboard; the code is
the same in both cases.

### Sign in with an SMS code

```go
// Dashboard › Login settings › SMS. Users need a phone number in their profile.
_, err := fox.SendSmsCode(ctx, foxlogin.SendSmsCodeInput{Phone: "+905321234567"}) // always "code_sent"
res, err := fox.SignInWithSms(ctx, foxlogin.SignInWithSmsInput{Phone: "+905321234567", Code: code})
```

The SMS goes out from the region of the user with that number. A number without the country
code is rejected with `invalid_field` before anything is sent.

### Only some countries (IP check)

```go
// Dashboard › Login settings › General: "Only listed countries" + IP check (sign-up, sign-in).
ip, err := fox.CheckIP(ctx) // &{Country:"US" SignUpAllowed:false SignInAllowed:true IPCheck:true}
if !ip.SignUpAllowed {
	// "Sign-up is not available in your country."
}
// The server refuses anyway with *foxlogin.Error code "ip_country_not_allowed" (403).
```

The IP is that of the caller: call it from where the user's request arrives (or from a client
app), not on behalf of another visitor.

### Two-factor authentication

```go
// The signed-in user turns 2FA on in their settings:
setup, err := fox.SetupTotp(ctx, foxlogin.SetupTotpInput{})                      // show setup.OtpauthURL as a QR code
on, err := fox.EnableTotp(ctx, foxlogin.EnableTotpInput{Code: code})            // first code from the app; show on.RecoveryCodes once
err = fox.DisableTotp(ctx, foxlogin.DisableTotpInput{Code: code})

// Application policy "required" (dashboard › Login settings › 2FA): a user without 2FA sets it
// up during sign-in, before getting a session.
res, err := fox.SignIn(ctx, foxlogin.SignInInput{Email: email, Password: password})
if res.MFASetupRequired {
	setup, err := fox.SetupTotp(ctx, foxlogin.SetupTotpInput{MFAToken: res.MFAToken})
	on, err := fox.EnableTotp(ctx, foxlogin.EnableTotpInput{Code: code, MFAToken: res.MFAToken})
	// signed in: on.User, session stored
}
```

`RecoveryCodes` is empty when the application turned recovery codes off. Without `MFAToken`
these calls need a signed-in user (`signed_out`, 401, otherwise).

### Sign-up in steps, reset links, more providers

```go
// Sign-up in three steps (email, code, then password and profile):
_, err = fox.StartSignUp(ctx, foxlogin.StartSignUpInput{Email: email, Country: "TR"})
_, err = fox.CheckSignUpCode(ctx, foxlogin.CheckSignUpCodeInput{Email: email, Code: code}) // Status "code_valid"
res, err := fox.CompleteSignUp(ctx, foxlogin.CompleteSignUpInput{
	Email: email, Code: code, Password: password, Profile: map[string]any{"username": "ayse"},
})

// Password reset: a code, or a link when the application uses reset links.
reset, err := fox.StartPasswordReset(ctx, foxlogin.StartPasswordResetInput{Email: email, RedirectURL: "https://your.app/reset"})
// reset.Status is "code_sent" or "link_sent"; the link opens your page with ?token=prt_...
_, err = fox.CheckPasswordResetLink(ctx, token) // Status "valid"
res, err = fox.ConfirmPasswordResetLink(ctx, foxlogin.ConfirmPasswordResetLinkInput{Token: token, Password: newPassword})

// Microsoft, GitHub and Apple work like Google; HandleRedirect handles every return.
u, err := fox.OAuthSignInURL(foxlogin.OAuthSignInURLInput{Provider: "github", RedirectURI: "https://your.app/auth/callback", State: state})
out, err := fox.HandleRedirect(ctx, req.URL.Query(), state)
```

### Magic links

`SendMagicLink` emails a sign-in link and a six-digit code. The link works once, for 15 minutes,
and only where it was asked for: the SDK makes a PKCE verifier, sends its challenge with the
request and the verifier with the sign-in.

**Desktop app, CLI, mobile app: one client per user.** The client keeps the verifier in its
session storage. Give it a storage that lasts, so a restarted app still finds it; the default
keeps everything in memory.

```go
fox, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_abc123", Storage: storage})

_, err = fox.SendMagicLink(ctx, foxlogin.SendMagicLinkInput{Email: email, RedirectURI: "https://your.app/auth/callback"})
// The link opens RedirectURI with fox_magic and fox_region in the query:
out, err := fox.HandleRedirect(ctx, returnURL.Query(), "")
```

Asking again keeps the verifier, so an earlier link still works.

**Web backend: keep the verifier yourself.** One client instance must not be shared by several
visitors with the stored verifier: they would all use the same one. Make a pair per visitor, keep
the verifier in that visitor's own server-side session, and use a client per request (a client
also holds the session of whoever signs in):

```go
pkce, err := foxlogin.NewPKCE()
visitor.Set("magic_verifier", pkce.CodeVerifier) // the visitor's own server-side session
_, err = fox.SendMagicLink(ctx, foxlogin.SendMagicLinkInput{
	Email: email, RedirectURI: "https://your.app/auth/callback", CodeChallenge: pkce.CodeChallenge,
})

// On https://your.app/auth/callback:
out, err := fox.HandleMagicLinkRedirect(ctx, req.URL.Query(), visitor.Get("magic_verifier"))
```

With a `CodeChallenge` the SDK stores nothing. An empty verifier means "use the stored one", so
send visitors without one back to the sign-in page. `SignInWithMagicLink` and
`SignInWithMagicLinkCode` take the verifier as `CodeVerifier`. In package `frontend/magiclink` the
same call is `HandleRedirectWithVerifier`.

**The email was opened on another device.** The person types the six-digit code from the email
where they asked for the link:

```go
res, err := fox.SignInWithMagicLinkCode(ctx, foxlogin.SignInWithMagicLinkCodeInput{Email: email, Code: code})
```

`CodeMagicLinkNotStarted` (`Status` 0, nothing is sent) means this client did not ask for a link,
or asked more than 15 minutes ago: send a new one. A wrong code is `invalid_code`.

**The link was opened somewhere else.** `HandleRedirect` then fails with `CodeLinkOtherBrowser`
(`link_other_browser`, 400). Nobody is signed in and the link stays usable: tell the person to
open it where they asked for it, or to enter the code there.

### Passkeys

Go has no passkey prompt, so the SDK gives you the two halves and your page runs the browser
part (`navigator.credentials.create` / `.get` with `options.publicKey`, then
`credential.toJSON()`), passing the credential JSON through.

```go
ch, err := fox.StartPasskeyRegistration(ctx) // the signed-in user adds a passkey
pk, err := fox.FinishPasskeyRegistration(ctx, foxlogin.FinishPasskeyRegistrationInput{
	PasskeyToken: ch.PasskeyToken, Credential: credentialJSON, Name: "MacBook",
})
list, err := fox.ListPasskeys(ctx)
_, err = fox.RenamePasskey(ctx, pk.ID, "Work laptop")
err = fox.DeletePasskey(ctx, pk.ID)

ch, err = fox.StartPasskeySignIn(ctx) // sign-in with no email typed
res, err = fox.FinishPasskeySignIn(ctx, foxlogin.FinishPasskeyInput{PasskeyToken: ch.PasskeyToken, Credential: credentialJSON})
```

A sign-in that needs a second factor sets `SignInResult.Factors` (`"totp"`, `"sms"`,
`"passkey"`) when the server sends them: `StartPasskeyMfa` / `FinishPasskeyMfa` for a passkey,
`SendMfaSmsCode(ctx, mfaToken)` then `VerifyMfa(ctx, foxlogin.VerifyMfaInput{MFAToken: t,
Code: code, Factor: "sms"})` for SMS. The signed-in user manages SMS two-factor with
`SetupSmsMfa`, `EnableSmsMfa`, `SendSmsMfaCode` and `RemoveSmsMfa`.

### Invitations

```go
info, err := fox.LookupInvitation(ctx, token) // token from the invitation link (fit_...)
res, err := fox.AcceptInvitation(ctx, foxlogin.AcceptInvitationInput{Token: token, Password: password, Name: "Ada"})
```

### Hosted sign-in pages

Fox Login can serve the sign-in, sign-up and reset pages. Send the browser there and take the
user back with a code (PKCE S256 and a state you compare):

```go
pkce, err := foxlogin.NewPKCE()
// Keep pkce.CodeVerifier and state in the visitor's server-side session, then redirect to:
u, err := fox.HostedSignInURL(foxlogin.HostedSignInURLInput{
	RedirectURI: "https://your.app/auth/callback", State: state, CodeChallenge: pkce.CodeChallenge, Locale: "tr",
})

// https://your.app/auth/callback?code=...&state=...&fox_region=tr
res, err := fox.HandleHostedRedirect(ctx, req.URL.Query(), foxlogin.HostedRedirectInput{
	State: state, CodeVerifier: pkce.CodeVerifier, RedirectURI: "https://your.app/auth/callback",
})
// (nil, nil) when the query carries no code; "invalid_state" when the state differs; a refused
// code is "invalid_grant" with Details["reason"]. The code is exchanged at the returned region.
bye, err := fox.HostedSignOutURL(ctx, foxlogin.HostedSignOutURLInput{RedirectURI: "https://your.app/"}) // "" when signed out
```

### Confirm it is you (step-up)

```go
_, err := fox.StepUp(ctx, foxlogin.StepUpInput{Password: password}) // or {Code: totpOrSmsCode}
// The stored access token is replaced with one whose auth_time is now; send the request again.
```

### Sign-up fields

```go
app, err := fox.GetAppConfig(ctx) // sign-in methods, providers and user fields of the application
// app.UserFields.Fields["username"].Mode == "required" -> show a required username input
_, err = fox.SignUp(ctx, foxlogin.SignUpInput{
	Email: email, Password: password, Country: "TR",
	Profile: map[string]any{"username": "ayse", "plan": "pro"},
})
```

A missing or invalid field returns an `*foxlogin.Error` with code `missing_field` /
`invalid_field` (400) or `field_taken` (409); `Details["field"]` names the field. A sign-in
method that is off answers `method_disabled` (403). `User.Profile` holds the field values.

## Server quick start

Use the server part in your backend to verify tokens your frontend sends as
`Authorization: Bearer <token>` — no call to Fox Login needed per request.

```go
claims, err := foxlogin.VerifyToken(ctx, token, foxlogin.VerifyOptions{
	ApplicationID: "app_123", // optional: reject tokens from other applications
})
if err != nil {
	var fe *foxlogin.Error
	if errors.As(err, &fe) {
		// fe.Code is "invalid_token" or "wrong_application"; fe.Status is 401.
	}
	return
}
fmt.Println("request from user", claims.Subject, "region", claims.Region)
```

`VerifyToken` accepts tokens issued by `https://api.foxlogin.app`, caches the public keys for
an hour and refetches them once when it sees a new key id. It picks the key by the token's
`kid` and refuses the token unless its `alg` is the algorithm of that key: EdDSA (Ed25519), or
ML-DSA-44 (FIPS 204, RFC 9964, JWK type `AKP`) for applications that chose it as `token_alg`.
`none`, HS256, RS256 and everything else is refused. ML-DSA-44 is checked by
`github.com/cloudflare/circl`. Set `VerifyOptions.Algorithm` to your application's
`token_alg` (`foxlogin.AlgEdDSA` or `foxlogin.AlgMLDSA44`) to refuse a token signed with the
other algorithm; once your application signs with ML-DSA-44 this keeps a token signed with the
region's Ed25519 key from being accepted in its place. Pass `Keys:
foxlogin.NewStaticJWKS(jwksJSON)` to verify offline against a fixed key set (useful in tests).

The claims also say how the user authenticated: `AMR`, `AuthTime`, `MFA`, `MFATime` (and
`Email`, `EmailVerified` when the application turned email claims on). Before a sensitive
action:

```go
if err := foxlogin.RequireFreshAuth(claims, foxlogin.FreshAuthOptions{MaxAge: 5 * time.Minute, MFA: true}); err != nil {
	// *foxlogin.Error "step_up_required" (403), Details["factor"] "password" or "mfa":
	// the client calls StepUp and sends the request again.
}
```

### Framework middleware: net/http, Gin, Echo

The `nethttp` package (standard library only, in this module) verifies the token of a request,
puts the claims in the request context and answers errors as JSON in the shape of Fox Login's
own errors, `{"error": {"code", "message"}}`. The token is read from `Authorization: Bearer …`,
else from the `foxlogin_token` cookie (`Options.CookieName`, `Options.HeaderOnly`).

```go
import (
	"github.com/METANETSOFT/foxlogin-go/nethttp"
	"github.com/METANETSOFT/foxlogin-go/server"
)

auth := nethttp.Options{VerifyOptions: server.VerifyOptions{ApplicationID: os.Getenv("FOXLOGIN_APPLICATION_ID")}}

mux.Handle("/api/me", nethttp.RequireAuth(auth)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	claims := nethttp.User(r.Context()) // *server.SessionClaims
	fmt.Fprintln(w, claims.Subject)
})))
// Only users whose token has the label role = admin (or a list containing admin):
mux.Handle("/api/admin", nethttp.RequireAuth(auth)(nethttp.RequireLabel("role", "admin")(adminHandler)))
// Only after a recent sign-in or step-up with a second factor:
mux.Handle("/api/delete-account", nethttp.RequireAuth(auth)(
	nethttp.RequireFreshAuth(server.FreshAuthOptions{MaxAge: 5 * time.Minute, MFA: true})(deleteHandler)))
```

| Middleware | Answers |
| --- | --- |
| `RequireAuth(opts)` | `401 signed_out` without a token, `401 invalid_token` / `wrong_application` for a bad one, `403 requirements_pending` for a sign-in that still owes requirements |
| `OptionalAuth(opts)` | never; `User(ctx)` is nil without a valid token |
| `RequireLabel(key, values...)` | `403 forbidden` unless the token's label `key` is (or contains) one of `values` |
| `RequireFreshAuth(opts)` | `403 step_up_required` with `details.factor` (`password` or `mfa`) |

`Authenticate`, `CheckLabel`, `CheckFreshAuth` and `WriteError` are there for other routers.

**Gin and Echo** have their own Go modules, so Gin or Echo is downloaded and compiled only when
you import them; this module never depends on either.

```sh
go get github.com/METANETSOFT/foxlogin-go/gin   # Gin
go get github.com/METANETSOFT/foxlogin-go/echo  # Echo v4
```

```go
import foxgin "github.com/METANETSOFT/foxlogin-go/gin"

api := r.Group("/api", foxgin.RequireAuth(foxgin.Options{VerifyOptions: server.VerifyOptions{ApplicationID: appID}}))
api.GET("/me", func(c *gin.Context) { c.JSON(200, gin.H{"id": foxgin.User(c).Subject}) })
api.DELETE("/users/:id", foxgin.RequireLabel("role", "admin"), deleteUser)
```

```go
import foxecho "github.com/METANETSOFT/foxlogin-go/echo"

api := e.Group("/api", foxecho.RequireAuth(foxecho.Options{VerifyOptions: server.VerifyOptions{ApplicationID: appID}}))
api.GET("/me", func(c echo.Context) error { return c.JSON(200, map[string]string{"id": foxecho.User(c).Subject}) })
api.DELETE("/users/:id", deleteUser, foxecho.RequireLabel("role", "admin"))
```

Both have `RequireAuth`, `OptionalAuth`, `RequireLabel`, `RequireFreshAuth` and `User(c)` with
the same answers as `nethttp`; the claims are also in the request context (`nethttp.User`).

`claims.Email` is empty for a user without an email; `PhoneNumber`, `PhoneNumberVerified` and
`PreferredUsername` carry the other identifiers. `VerifyToken` refuses a token with a non-empty
`req` claim (a sign-in that still owes requirements) with `403 requirements_pending`
(`err.(*foxlogin.Error).Requirements()` lists them).

### Admin (management API)

Pass a secret key (`sk_live_...`) for one application, or an organization API key
(`fk_live_...`) for all applications. Keep both on your server only. Never ship them to a
client.

```go
// A secret key belongs to one application. Copy it from the application's API keys tab.
admin, err := foxlogin.NewAdminClient(foxlogin.AdminOptions{SecretKey: os.Getenv("FOXLOGIN_SECRET_KEY")})
if err != nil {
	log.Fatal(err)
}

user, err := admin.Users.Create(ctx, "app_123", foxlogin.CreateUserInput{
	Email: "new@user.com", Country: "TR",
})
if err != nil {
	var fe *foxlogin.Error
	if errors.As(err, &fe) && fe.Code == "email_exists" {
		fmt.Println("already exists as", fe.Details["user_id"])
	}
}
```

A secret key works only inside its own application, within the role you gave it (Full access,
Read and write users, Read only). For work across applications, such as creating a new
application, use an organization API key (page "API keys" in the dashboard). `APIKey` and
`SecretKey` are the same option.

```go
org, err := foxlogin.NewAdminClient(foxlogin.AdminOptions{APIKey: os.Getenv("FOXLOGIN_API_KEY")})
if err != nil {
	log.Fatal(err)
}
app, err := org.Applications.Create(ctx, foxlogin.CreateApplicationInput{
	Name: "Anka Market", Region: "TR",
	TokenAlg: foxlogin.AlgMLDSA44, // optional; EdDSA by default
})

// Username sign-in needs the "username" user field on (400 username_field_off otherwise).
on := true
_, err = org.Applications.Update(ctx, app.ID, foxlogin.UpdateApplicationInput{
	SignIn: &foxlogin.UpdateApplicationSignIn{Username: &on},
})

// Password policy, lockout, session lifetime, disposable e-mail blocking and the browser
// origins of the publishable key. UpdateApplicationInput has a field for every field of
// ApplicationUpdateInput (UpdateApplicationPassword, ...Lockout, ...Session, ...Identifiers,
// ...PasswordReset, ...SignUp, ...MFA; UserFields, SMS, Hosted, Captcha, Passkeys, Providers,
// CountryRestriction and SignInRedirects as maps). Nil fields are not sent.
minLen, attempts, idle := 12, 5, 120 // idle 0 sends null: no idle timeout
_, err = org.Applications.Update(ctx, app.ID, foxlogin.UpdateApplicationInput{
	Password:             &foxlogin.UpdateApplicationPassword{MinLength: &minLen, RequireSymbol: &on},
	Lockout:              &foxlogin.UpdateApplicationLockout{MaxAttempts: &attempts},
	Session:              &foxlogin.UpdateApplicationSession{IdleTimeoutMinutes: &idle},
	BlockDisposableEmail: &on,
	AllowedOrigins:       []string{"https://app.example.com"},
})

// For an organization an AI agent opened over MCP: a link for a person to claim it.
// 409 already_claimed, 404 not_agent_account.
link, err := org.Organization.ClaimLink(ctx) // link.ClaimURL
```

`admin.Tokens.Verify(ctx, "app_123", token)` asks Fox Login to verify a token
(`POST /v1/applications/{appId}/tokens/verify`, scope `users:read`; `Valid`, `Alg`, `Claims`,
or a 401 error). It is a fallback for platforms that cannot verify an algorithm locally:
`VerifyToken` above stays the default. Call it only from your server; Fox Login refuses it with
`403 secret_key_in_browser` when the request comes from a browser or app (`Origin` or
`Sec-Fetch-Site`). Like local verification it does not check whether the session was revoked.

More of the Management API:

```go
batch, err := admin.Users.Batch(ctx, "app_123", []string{"usr_tr_1", "usr_eu_2"}) // Data, NotFound, Partial
keys, err := admin.Users.ListPasskeys(ctx, "app_123", userID)
err = admin.Users.DeletePasskey(ctx, "app_123", userID, passkeyID)

inv, err := admin.Invitations.Create(ctx, "app_123", foxlogin.CreateInvitationInput{
	Email: "new@anka.com.tr", Country: "TR", RedirectURL: "https://your.app/join", InviterName: "Mehmet",
})
_, err = admin.Invitations.Bulk(ctx, "app_123", foxlogin.BulkInvitationsInput{Emails: emails, Country: "TR"})
page, err := admin.Invitations.List(ctx, "app_123", foxlogin.ListInvitationsInput{Status: "pending"})
_, err = admin.Invitations.Revoke(ctx, "app_123", inv.ID)
_, err = admin.Invitations.Resend(ctx, "app_123", inv.ID)

providers, err := admin.Providers.List(ctx, "app_123")
on := true
_, err = admin.Providers.Update(ctx, "app_123", "github", foxlogin.UpdateProviderInput{
	Enabled: &on, Mode: "custom",
	Credentials: &foxlogin.ProviderCredentials{ClientID: "...", ClientSecret: os.Getenv("GITHUB_CLIENT_SECRET")},
})
```

Users with any identifier, list filters and identifiers:

```go
// Give at least one of Email, Phone, Username (else missing_identifier, nothing sent).
user, err = admin.Users.Create(ctx, "app_123", foxlogin.CreateUserInput{
	Phone: "+905321234567", PhoneVerified: true, Username: "ece_k", Country: "TR",
})

// A guest account: username, password and country only (no email or phone). The app then
// signs in with SignIn(ctx, foxlogin.SignInInput{Identifier: "player_42", Password: pw}).
user, err = admin.Users.Create(ctx, "app_123", foxlogin.CreateUserInput{
	Username: "player_42", Password: pw, Country: "TR",
})

no := false
page, err := admin.Users.List(ctx, "app_123", foxlogin.ListUsersInput{
	EmailVerified: &no, PhoneVerified: &no, Labels: []string{"store:kadikoy"}, Limit: 50,
}) // Data, NextCursor, Total (with Count), RegionsUnavailable, Partial

ids, err := admin.Users.ListIdentifiers(ctx, "app_123", userID) // Identifiers, Frozen
res, err := admin.Users.AddIdentifier(ctx, "app_123", userID, foxlogin.AddIdentifierInput{Kind: "email", Value: "a@b.com"})
if res.ApprovalRequested() {
	// 202: a key that needs approval made an approval request (res.Request) instead.
}
yes := true
_, err = admin.Users.UpdateIdentifier(ctx, "app_123", userID, "idn_1", foxlogin.UpdateIdentifierInput{Primary: &yes})
_, err = admin.Users.DeleteIdentifier(ctx, "app_123", userID, "idn_1")
_, err = admin.Users.Unfreeze(ctx, "app_123", userID) // after a dispute

// A magic link your backend received: valid, and for whom? 410 link_stale when used or replaced.
v, err := admin.Links.Verify(ctx, token, foxlogin.VerifyLinkOptions{ExpectEmail: "a@b.com"})
```

### Let users choose a label

Users cannot pick labels at sign-up (the server refuses them there). Show the choices in your
own app, send the choice to your backend, and set it there with the secret key:

```go
// Your backend, after checking the user's session (VerifyToken):
labels, err := admin.Users.SetLabels(ctx, "app_123", claims.Subject, foxlogin.Labels{
	"store": foxlogin.Label(choice), // check that choice is one you offer
})
```

`SetLabels` replaces the user's labels (`PUT /v1/applications/{appId}/users/{userId}/labels`).

## Hosts and paths: the discovery document

The SDK does not hard-code where Fox Login's servers are. On first use it reads the
deployment's discovery document, `GET /.well-known/foxlogin-configuration` (which regions
exist, their hosts, the key sets, and the method, path and kind of server of every
operation), and sends every call where the document says. A region or path added after this
version was released is used without updating it.

- **Cache.** The document is kept in memory (and, in `Client`, in the session `Storage`) for
  its `max-age` (5 minutes); after that calls use the copy while it is revalidated in the
  background with `If-None-Match` (a `304` keeps the copy).
- **Fallback.** When Fox Login cannot be reached, or answers something that is not a usable
  document, calls go on with the last good copy, and without one with the built-in hosts and
  paths (today's). Discovery never fails a sign-in by itself.
- **Host check.** A document is used only when every host in it is `https` on `foxlogin.app`
  or a name under it. Anything else (a tampered or misconfigured document) is ignored and the
  last good copy stays in use.
- **`FOXLOGIN_BASE_URL` (staging, self-hosting).** Set this environment variable to the
  deployment root, e.g. `FOXLOGIN_BASE_URL=https://api-staging.foxlogin.app`, and every client
  (`NewClient`, `NewAdminClient`, `VerifyToken`) reads the discovery document there and uses its
  region hosts, management API and key sets, with no code change. The value is trimmed, an
  empty value counts as unset, and trailing `/` are removed; its host is trusted by the host
  check. An explicit `BaseURL` or `DiscoveryURL` option wins over the variable
  (`foxlogin.EnvBaseURL()` returns the value in use).
- **Override (tests, self-hosting, staging).** `BaseURL` reads the document from that host and
  trusts that host name; `DiscoveryURL` reads it from another address;
  `AllowedHosts: []string{"auth.example.com", "http://localhost:8081"}` lets the document name
  other hosts. `http` is accepted only for `localhost`, `127.0.0.1` and `::1`, and only when
  allowed this way. `RegionHosts` still pins a region's host.

```go
fox, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_...", BaseURL: "http://localhost:8081"})
doc := fox.GetDiscovery(ctx) // the document in use (or the built-ins)

// Any operation by its name (operationId in the API reference), also one newer than the package:
var sessions map[string]any
err := fox.Request(ctx, "client.sessions.list", foxlogin.RequestOptions{}, &sessions) // signed-in user's region
start, err := fox.OperationURL(ctx, "oauth.start", foxlogin.RequestOptions{Params: map[string]string{"provider": "github"}})

admin, _ := foxlogin.NewAdminClient(foxlogin.AdminOptions{SecretKey: os.Getenv("FOXLOGIN_SECRET_KEY")})
err = admin.Request(ctx, "users.sessions.revoke_all", foxlogin.RequestOptions{
	Params: map[string]string{"app_id": "app_...", "user_id": "usr_..."},
}, nil)
```

`Request` fills the `{name}` placeholders of the path from `Params` (URL-encoded), adds
`Query`, sends `Body` as JSON and returns `*foxlogin.Error` like the typed methods.
`VerifyToken` uses the document too: the key sets of every region (`jwks_uris`) and its
`issuer`; `JWKSURL`, `Keys` and `Issuer` still override them.

## Errors

Every failing call returns a `*foxlogin.Error` (works with `errors.As`) carrying `Status`,
`Code`, `Message`, `Retryable`, `RetryAfter` (seconds, from `Retry-After`), `Region` and
`Details`. Newer codes pass through as `Code` as they are, for example `username_field_off`,
`required_after_users`, `secret_key_in_browser`, `already_claimed`, `not_agent_account`,
`claim_not_found` and `agent_sign_ups_closed`.

Identifier codes have constants and `foxlogin.HasCode(err, code)` checks them:
`CodeRequirementsPending` (403), `CodeStrongFactorRequired` (403, `Factors()`),
`CodeLinkStale` (410), `CodeLinkOtherBrowser` (400), `CodeIdentifierTaken`,
`CodeIdentifierChange2FARequired` (end user),
`CodeIdentifierChangeRequired` (Management API user update),
`CodeLastIdentifier`, `CodeRequiredIdentifier` (409), `CodeIdentifiersFrozen` (423),
`CodeLabelsNotAllowed`, `CodePlanLimit` (402),
`CodeCustomFieldNotDeletable`, and the local `CodeMagicLinkNotStarted`, `CodeMissingIdentifier`,
`CodeInvalidEmail`, `CodeInvalidPhone`, `CodeInvalidUsername`.

## Testing

```sh
go vet ./...
go test -race ./...
(cd gin && go test -race ./...)
(cd echo && go test -race ./...)
```

Tests use `httptest` (no network) and a locally generated Ed25519 key pair for token
verification — nothing talks to the live service.

## License

MIT, see [LICENSE](./LICENSE).
