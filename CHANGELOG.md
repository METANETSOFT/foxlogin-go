# Changelog

All notable changes to this project are documented in this file.

## [0.4.0] - 2026-12-03

### Added

- Google sign-in: `Client.GoogleSignInURL(GoogleSignInURLInput{RedirectURI, State, Country})`,
  `Client.ExchangeGoogleCode(ctx, code)` (the `fox_code` on the redirect URI; returns a
  `SignInResult` like `SignIn`) and `Client.CompleteGoogleSignUp(ctx,
  CompleteGoogleSignUpInput{Ticket, Country})` for a new user whose country is needed. Works the
  same with Fox Login's Google app and with an application's own Google app.
- `Client.GetAppConfig(ctx)` returns an `AppConfig` with the application's sign-in methods,
  providers and user fields; `SignUpInput.Profile` sends the values of those fields and
  `User.Profile` holds them.
- New error codes `method_disabled`, `missing_field`, `invalid_field` and `field_taken` arrive
  as `*Error`; `Details["field"]` names the field.

## [0.3.1] - 2026-12-02

### Changed

- `NewAdminClient` accepts per-application secret keys (`sk_live_…`) as well as organization
  API keys (`fk_live_…`). Other keys return an `*Error` with code `invalid_api_key`.

### Added

- `AdminOptions.SecretKey`, same as `APIKey` (wins when both are set).

## [0.3.0] - 2026-12-02

### Changed

- **Breaking:** `SignIn`, `VerifySignUp`, `SignInWithCode` and `ConfirmPasswordReset` now
  return `(*SignInResult, error)` instead of `(*User, error)`. `SignInResult.User` is set and
  the session stored on success; `SignInResult.MFARequired` is true (nothing stored) when the
  account has two-factor authentication on, with `SignInResult.MFAToken` to pass to `VerifyMfa`.

### Added

- `VerifyMfa` — finishes a sign-in that returned `MFARequired` (`POST /v1/client/sign_in/mfa`),
  stores the session and returns the signed-in `*User`.
- Passwordless sign-in: `SendSignInCode`, `SignInWithCode`.
- Password reset: `StartPasswordReset`, `ConfirmPasswordReset`.

## [0.1.0] - 2026-12-02

### Added

- Initial release.
- Client part: `NewClient`, region parsed from the publishable key, sign up, verify sign up,
  sign in, refresh, sign out, `GetToken` (auto-refreshes within 60s of expiry, concurrent
  callers share one in-flight refresh), `OnChange` listener, pluggable `SessionStorage`
  (`NewMemoryStorage` default).
- Server part: `VerifyToken` — EdDSA (Ed25519) only, issuer check, 60s leeway, JWKS fetched
  from `https://api.foxlogin.app/.well-known/jwks.json` and cached for 1 hour (refetched once
  on an unknown `kid`), optional application id check, injectable `KeySource` for tests.
- Admin part: `NewAdminClient` — applications create/list/get, users create/get.
- `*Error` type usable with `errors.As`, carrying `Status`, `Code`, `Message`, `Retryable`,
  `RetryAfter`, `Region` and `Details`.
