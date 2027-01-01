# Changelog

All notable changes to this project are documented in this file.

## [Unreleased]

### Security

- Social sign-in checks `state` and uses PKCE (fox-operations#4043, #3966). The start URLs always
  carry `state` and an S256 `code_challenge`; without your own values the SDK makes them, keeps
  them 15 minutes in the client's session storage, and `HandleRedirect` checks `state` and sends
  the verifier.
- **Behaviour change:** a provider return that cannot be checked fails with `invalid_state`. If
  another client or process handles the return, keep `state` yourself and pass it.
- Web backends: new `CodeChallenge` field of the URL inputs (pass `State` with it),
  `social.HandleRedirectWithVerifier` and `social.ExchangeCodeWithVerifier`.

## [1.12.1] — 24 December 2026

Fixes magic-link sign-in. Nothing breaks: existing code compiles and runs unchanged.

Tags: `v1.12.1`, `gin/v1.12.1`, `echo/v1.12.1`. `foxlogin.Version` is `"1.12.1"`.

### Fixed

- Magic-link sign-in failed with `400 invalid_code_challenge` in 1.12.0 and earlier, because the
  SDK did not send the PKCE challenge the server requires. `SendMagicLink` (`magiclink.Send`) now
  makes a verifier, keeps it in the client's session storage for 15 minutes and sends its
  challenge; `SignInWithMagicLink`, `HandleRedirect` and `magiclink.HandleRedirect` send the
  verifier. Existing calls work without a change when the same client, or one with the same
  storage, asks for the link and handles the return.

### Added

- `SignInWithMagicLinkCode` (`magiclink.SignInWithCode`): sign in with the six-digit code from the
  same email when it was opened on another device.
- For web backends that keep the verifier per visitor: `SendMagicLinkInput.CodeChallenge`,
  `SignInWithMagicLinkInput.CodeVerifier`, `Client.HandleMagicLinkRedirect` and
  `magiclink.HandleRedirectWithVerifier`, with the existing `NewPKCE`.
- `CodeLinkOtherBrowser` (`link_other_browser`): the link was opened where it was not asked for.
  Nobody is signed in and the link stays usable. `CodeMagicLinkNotStarted`
  (`magic_link_not_started`): this client has no live verifier.

## [1.12.0] — 16 December 2026

First stable release. Same API as 0.12.0; from now on we follow semantic versioning (breaking
changes only in a new major version).

Tags: `v1.12.0`, `gin/v1.12.0`, `echo/v1.12.0`. `foxlogin.Version` is `"1.12.0"`.

## [0.12.0] — 16 December 2026

Stable release of everything since 0.9.0 (the 0.10 and 0.11 betas below) plus: flexible
sign-in identifiers (email, phone, username), sign-in requirements, identifier changes with a
strong second factor, guest sign-up removed, the full application update, a security fix that
makes `VerifyOptions.ApplicationID` required by default (fox-operations#3960), and net/http,
Gin and Echo middleware. Tags: `v0.12.0`, `gin/v0.12.0`, `echo/v0.12.0`.

- `foxlogin.Version` is the SDK release (`"0.12.0"`).

### Fixed: region of new-style user ids

- The region is read from both user id shapes: `usr_eu_…` (older servers) and `usr_eu1_…`
  (newer servers add a cell number after the region). The same applies to region-bound tokens
  such as `prt_tr1_…` and `fit_eu1_…`. Before, an id like `usr_eu1_…` named no region and calls
  after sign-in went to the entry host.

### Application update carries every setting

- `UpdateApplicationInput` carries every setting `PATCH /v1/applications/{app_id}` accepts:
  `Description`, `Identifiers`, `Password`, `Lockout`, `Session`, `BlockDisposableEmail`,
  `PasswordReset`, `SignInRedirects`, `SignUp`, `MFA`, `AllowedOrigins` (replaces the list,
  an empty non-nil slice allows every origin), `SMS`, `Hosted`, `Captcha`, `Passkeys` and the
  rest. Unset fields are not sent.

### Identifier changes: strong factor instead of an old-value code

- The server no longer sends a code to the old value. Adding or changing an email or phone runs
  `factor` then `new_code`; deleting any identifier, or adding/changing a username, runs
  `factor` only. Docs and examples updated.
- `SubmitOldCode` is deprecated: it keeps working, but only changes started before 2026-12-15
  carry an `old_code` step. `StepOldCode` stays for those legacy changes.
- New `CodeIdentifierChange2FARequired` (`identifier_change_2fa_required`, 409): `UpdateProfile`
  changing email, phone or username now answers this (was `identifier_change_required`), with
  `Details["field"]`, `Details["factors"]` and `Details["steps"]`. `CodeIdentifierChangeRequired`
  stays for the Management API user update (owners are not subject to 2FA).

### Added: framework middleware (net/http, Gin, Echo)

- New package `nethttp` (standard library only): `RequireAuth`, `OptionalAuth`,
  `RequireLabel`, `RequireFreshAuth` middleware and `User(ctx)`. The token is read from
  `Authorization: Bearer …`, else the `foxlogin_token` cookie; errors are answered as
  `{"error": {"code", "message"}}` (`401 signed_out` / `invalid_token`, `403 forbidden` /
  `requirements_pending` / `step_up_required`).
- New Go modules `github.com/METANETSOFT/foxlogin-go/gin` (package `foxgin`) and
  `github.com/METANETSOFT/foxlogin-go/echo` (package `foxecho`, Echo v4) with the same
  middleware. They are separate modules: this module's `go.mod` does not gain Gin or Echo, and
  applications that do not import them never download or compile them. On release, tag them
  `gin/vX.Y.Z` and `echo/vX.Y.Z` and point their `require` at the `foxlogin-go` release that has
  `nethttp`.

### Security fix (fox-operations#3960): `ApplicationID` is required by default

Every application in a region signs session tokens with the same region key, so a valid
signature alone never proved which application issued a token. Before this change,
`VerifyToken` only compared the token's application when a caller explicitly passed
`ApplicationID` — the default accepted *any* application's token. A free account could mint
a token on its own application, set labels like `{"role": "admin"}` or a spoofed
`email`/`email_verified`, and a victim backend that forgot to pass `ApplicationID` would
accept it: privilege escalation / account takeover across tenants. Fox Login's own servers
were not affected.

- **Breaking:** `VerifyToken` now returns `*Error{Code: "missing_application_id"}` (401) by
  default unless the caller sets `VerifyOptions.ApplicationID` (recommended) or explicitly
  opts out with `VerifyOptions.MultiApp: true` for a backend that deliberately serves more
  than one of its own applications and checks `SessionClaims.ApplicationID`/`Audience`
  itself.
- New `SessionClaims.Audience` (`aud`, omitted when empty): the application a token was
  issued for. `VerifyToken` compares `Audience`, falling back to the legacy `ApplicationID`
  (`app`) claim for tokens signed before this change.
- Migration: set `ApplicationID: "<your app id>"` on every `VerifyOptions` passed to
  `VerifyToken` (or `MultiApp: true` if you intentionally verify tokens from more than one
  of your own applications and check the audience yourself).

Flexible sign-in identifiers: email, phone number or username, email may be missing;
sign-in requirements; identifier changes.

### Removed: guest sign-up

- **`SignUpAsGuest` and `GuestSignUpInput` are removed** (`POST /v1/client/sign_up/guest` no
  longer exists), together with `AppIdentifiers.Guest` (`identifiers.guest` from older servers
  is ignored), the `client.sign_up.guest` discovery operation and `CodeGuestDisabled`. Guests
  are now ordinary username accounts that your server creates with the secret key:
  `admin.Users.Create(ctx, appID, foxlogin.CreateUserInput{Username: u, Password: pw, Country: "TR"})`
  (no email or phone); the app then signs in with `SignIn` (`Identifier: u`, `Password: pw`).
  `Identifier.Source` can still be `"guest"` on accounts made before.

### Breaking changes

- **`User.Email` is `*string`** (`nil` for a user without an email). Use `user.EmailAddress()`
  for the old `string` behaviour. `User` also gains `Phone *string`, `PhoneVerified`,
  `Username *string`, `Identifiers []Identifier` and `Frozen`.
- **`SignUp` no longer requires an email.** Give any of `Email`, `Phone`, `Username`; with none
  it returns `missing_identifier` before sending. `password` is sent only when set. The answer
  is `verification_sent` with `Channel` (`"email"` or `"phone"`), or, for a username alone,
  `SignIn` with the sign-in outcome.
- **Restricted token pairs are never stored.** A sign-in, sign-up or refresh that answers
  `status: "requirements"` keeps the user signed out: `SignInResult.Status ==
  "requirements"` (or a `403 requirements_pending` error from a refresh, which also clears the
  stored session), the token held only in `PendingRequirements()`.
- **`VerifyToken` refuses tokens with a non-empty `req` claim** with `403
  requirements_pending` (`Error.Requirements()`).
- **No labels at sign-up.** The server dropped `label_groups` and refuses labels at sign-up
  (`labels_not_allowed`); this SDK never sent them. Set labels from your backend with the new
  `UsersService.SetLabels`.
- `CreateUserInput` sends `email` / `email_verified` only when `Email` is set, and refuses an
  input with no email, phone or username (`missing_identifier`).

### Added

- `SignInInput.Identifier`, `SendSignInCodeInput.Identifier` / `SignInWithCodeInput.Identifier`
  (`POST /v1/client/sign_in/code` and `/code/verify`), `StartPasswordResetInput.Identifier`,
  `ConfirmPasswordResetInput.Identifier`, `LocateInput.Identifier`, `StartSignUp` /
  `CheckSignUpCode` / `CompleteSignUp` with phone or identifier; phone identifiers are located
  by phone. `IdentifierKind(typed, defaultCallingCode)` and `HostForIdentifier`.
- `SignUpInput.Phone`, `SignUpInput.Username`, `VerifySignUpInput.Phone` / `Identifier`.
- `AppConfig.Identifiers` (`Email`, `Phone`, `Username` modes, `DefaultCallingCode`),
  `AppConfig.SignIn.SMS`, `CustomField.OffSince`; field mode `"on"` is read as `"optional"`.
- Requirements: `TokenPair.Status`, `Requirements`, `Details`, `RequirementsToken`;
  `SignInResult.Requirements`, `RequirementDetails`, `RequirementsToken`, `RequirementsUser`;
  `PendingRequirements()`, `CompleteRequirements` (`POST /v1/client/requirements/complete`).
  Profile and identifier calls use the requirements token while pending. `mfa.EnableTotp` /
  `EnableSms` report `RequirementsPending` instead of losing recovery codes.
- Identifier changes: `ListIdentifiers`, `StartIdentifierChange`, `SubmitOldCode`,
  `PasskeyOptionsForChange`, `SubmitFactor`, `ConfirmIdentifierChange`,
  `ResendIdentifierChangeCode`, `CancelIdentifierChange`, `MakeIdentifierPrimary`,
  `DisputeIdentifierChange`, `RestoreIdentifierDispute`.
- `SessionClaims.PhoneNumber`, `PhoneNumberVerified`, `PreferredUsername`, `Req`.
- Management API: `CreateUserInput.Phone`, `Username`, `PhoneVerified`, `Profile`;
  `UsersService.List` (`ListUsersInput` filters incl. `EmailVerified` / `PhoneVerified` and
  `key:value` labels), `SetLabels`, `ListIdentifiers`, `AddIdentifier`, `UpdateIdentifier`,
  `DeleteIdentifier` (202 `approval_requested` → `ApprovalRequested()`), `Unfreeze`;
  `FoxLoginServer.Links.Verify` (`POST /v1/links/verify`).
- Error codes and `HasCode`: `requirements_pending`, `strong_factor_required` (`Factors()`),
  `link_stale`, `identifier_taken`, `identifier_change_required`, `last_identifier`,
  `required_identifier`, `identifiers_frozen`, `labels_not_allowed`,
  `missing_identifier`, `plan_limit`, `custom_field_not_deletable`, `invalid_phone`,
  `invalid_username`.
- Discovery: built-in operations for the new client, user, identifier and link endpoints.

### Earlier in this release

SDK contract 0.11: username sign-in, server-side token verification, claim links.

- **Frontend and server entry points.** `github.com/METANETSOFT/foxlogin-go/frontend`
  (`FoxLoginFrontend`, `frontend.New`, `frontend.Options`): the core end-user client.
  `github.com/METANETSOFT/foxlogin-go/server` (`FoxLoginServer`, `server.New`,
  `server.Options`, `VerifyToken`): the Management API client and token verification;
  `AdminClient`, `AdminOptions` and `NewAdminClient` stay as its earlier names. Social sign-in,
  magic links, passkeys, 2FA setup and step-up, SMS sign-in, the hosted pages and invitations
  are the packages `frontend/social`, `frontend/magiclink`, `frontend/passkeys`,
  `frontend/mfa`, `frontend/sms`, `frontend/hosted` and `frontend/invitations`: functions that
  take the core client, linked only when imported. `social.HandleRedirect` handles social
  returns only and `magiclink.HandleRedirect` magic-link returns. The root package keeps every
  name: `foxlogin.Client` embeds `*frontend.FoxLoginFrontend` and has every feature as a
  method (its `HandleRedirect` handles both kinds of return); the other names are aliases of
  the same types.
- **`FOXLOGIN_BASE_URL` environment variable** (`BaseURLEnv`, `EnvBaseURL`): the deployment
  root (e.g. `https://api-staging.foxlogin.app`) where the discovery document is read, for
  `NewClient` (region hosts then come from the document), `NewAdminClient` (also the Management
  API base) and `VerifyToken`. Explicit `BaseURL` / `DiscoveryURL` options win.
- **Username sign-in.** `SignInInput.Identifier` sends `{identifier, password}`: the email, or
  the username where the application's `sign_in.username` is on (`AppConfig.SignIn.Username`,
  new). An identifier without `@` is located as a username (`POST /v1/client/locate
  {"username"}`, cached) when that setting is on, else it goes to the entry host. `Email` keeps
  working and still sends `email`.
- **`Client.Locate`** (`LocateInput`, `LocateResult`): the region of a user by email, phone or
  username.
- **`AdminClient.Tokens.Verify`**: `POST /v1/applications/{appId}/tokens/verify` (scope
  `users:read`), returns `TokenVerification` (`Valid`, `Alg`, `Claims`). Server only (refused
  with `403 secret_key_in_browser` from a browser or app); local `VerifyToken` (EdDSA and
  ML-DSA-44 via `github.com/cloudflare/circl`) stays the default.
- **`CreateApplicationInput.TokenAlg`** (`token_alg`: `EdDSA` or `ML-DSA-44`), sent only when
  set.
- **`ApplicationsService.Update`** (`PATCH /v1/applications/{appId}`) with
  `UpdateApplicationInput{Name, SignIn: &UpdateApplicationSignIn{Username}}`;
  `Application.SignIn` holds the settings the API returns.
- **`AdminClient.Organization.ClaimLink`**: `POST /v1/claim-link` (organization key) returns
  the `claim_url` for an organization an AI agent opened over MCP.
- Built-in operations `applications.tokens.verify`, `applications.update` and
  `organization.claim_link` for discovery.
- README: an AI agent can start with the MCP server at `https://api.foxlogin.app/mcp` (tool
  `create_account`, no key).

## [0.11.0-beta.1] - 2026-12-11

Pre-release (tag `v0.11.0-beta.1`): SDK contract 0.11, hosts and paths come from the
deployment's discovery document.

- **Discovery.** Every call looks its operation up in
  `GET /.well-known/foxlogin-configuration` (method, path, kind of server) and goes to the host
  the document names: region hosts, the Management API, the key sets. A region or path added
  later is used without updating the module. The document is read on first use, kept for its
  `max-age` (memory, and the session `Storage` in `Client`) and revalidated with
  `If-None-Match`. When it cannot be read the last good copy is used, and without one the
  built-in hosts and paths; a document naming a host outside `foxlogin.app` is ignored.
- **New options** `DiscoveryURL` and `AllowedHosts` (`ClientOptions`, `AdminOptions`,
  `VerifyOptions`); `BaseURL` now also reads the document from that host and trusts it. `http`
  only for localhost. `VerifyOptions` also gets `Issuer` and `HTTPClient`.
- **New methods.** `Client.Request`, `Client.OperationURL`, `Client.GetDiscovery`;
  `AdminClient.Request`, `AdminClient.GetDiscovery`; types `DiscoveryDocument`,
  `RequestOptions`.
- **VerifyToken** loads the key set of every region the document lists (`jwks_uris`) and
  checks `iss` against the document's `issuer`; an unknown `kid` reads the document again
  first (at most every 30 seconds). With `JWKSURL` or `Keys` no document is read and the
  issuer is `https://api.foxlogin.app` unless `Issuer` says otherwise.
- `AdminOptions.BaseURL` still pins the Management API host; without it the host is the
  document's `management_api`.
- The URL builders (`HostedSignInURL`, `OAuthSignInURL`, `GoogleSignInURL`) return at once, so
  they use the document already read (or the built-ins before the first read).

## [0.10.0-beta.1] - 2026-12-10

Pre-release (tag `v0.10.0-beta.1`): it follows server features that are not on the production
service yet. Brings the Go SDK up to the JavaScript SDK 0.10.0-beta.1.

- Calls after sign-in go to the account's region: refresh, sign-out, profile, two-factor
  setup, step-up, passkeys and SMS go to the host of the region the account lives in (the
  user's `region`, else the token's `rgn`, else the `usr_<region>_` id), whichever host the
  sign-in went to. Before, a stored session could keep the entry host (EU) for an account in
  TR and those calls were refused (`401 invalid_token`; a refused refresh signed out). A
  `409 wrong_region` on such a call is followed once and its host remembered. New
  `AccountHost(ctx)`: that host, for your own calls with the access token.

### Added

- **Token verification.** `VerifyToken` picks the key by the token's `kid` from a key set with
  several keys and accepts ML-DSA-44 tokens (FIPS 204, RFC 9964, JWK type `AKP`) next to EdDSA,
  for applications that set `token_alg`. A token whose `alg` is not the algorithm of its key is
  refused. ML-DSA-44 is checked by `github.com/cloudflare/circl` (new dependency). New
  `VerifyOptions.Algorithm` (`AlgEdDSA`, `AlgMLDSA44`): set it to your application's
  `token_alg` to refuse a token signed with the other algorithm. New `VerificationKey`,
  `VerificationKeySource` and `NewStaticJWKS` (a fixed key set with both key types).
- **Token claims.** `SessionClaims` has the optional `AMR`, `AuthTime`, `MFA`, `MFATime`,
  `Email` and `EmailVerified`. `RequireFreshAuth(claims, FreshAuthOptions{MaxAge, MFA,
  MFAMaxAge})` returns `step_up_required` (403, `Details["factor"]`) before a sensitive
  action; `Client.StepUp` gets the fresh token (the refresh token is kept).
- **Sign-up in steps:** `StartSignUp`, `CheckSignUpCode`, `CompleteSignUp`.
- **Password reset by link:** `StartPasswordResetInput.RedirectURL` (result `link_sent`),
  `CheckPasswordResetLink`, `ConfirmPasswordResetLink`.
- **Passkeys:** `StartPasskeyRegistration` / `FinishPasskeyRegistration`, `ListPasskeys`,
  `RenamePasskey`, `DeletePasskey`, `StartPasskeySignIn` / `FinishPasskeySignIn`,
  `StartPasskeyMfa` / `FinishPasskeyMfa`. Your page runs the browser prompt; the SDK carries
  the JSON. `SignInResult.Factors` lists the second factors when the server sends them.
- **Invitations:** `LookupInvitation`, `AcceptInvitation`; `AdminClient.Invitations`
  (`Create`, `Bulk`, `List`, `Get`, `Revoke`, `Resend`).
- **More providers:** `OAuthSignInURL` for Microsoft, GitHub and Apple (and Google; any other
  provider fails with `invalid_provider` before a request); `HandleRedirect` handles all of
  them and magic links (`SendMagicLink`, `SignInWithMagicLink`). `AdminClient.Providers`
  (`List`, `Get`, `Update`).
- **SMS as a second factor:** `SendMfaSmsCode`, `VerifyMfaInput.Factor` (`"sms"`),
  `SetupSmsMfa`, `EnableSmsMfa`, `SendSmsMfaCode`, `RemoveSmsMfa`.
- **Hosted sign-in pages:** `NewPKCE`, `HostedSignInURL`, `HandleHostedRedirect` (S256 PKCE
  and a state check), `ExchangeHostedCode` (at the region of `fox_region`),
  `HostedSignOutURL`.
- `AdminClient.Users`: `Batch`, `ListPasskeys`, `DeletePasskey`.

### Changed

- `VerifyToken` now also refuses a token without a `kid` or without `sub` (Fox Login never
  issued such tokens). The error for a provider sign-in that did not finish no longer says
  "Google". Every other existing call and result is unchanged.
### Changed (breaking)

- **Labels are a string or a list of strings.** New `Labels` (`map[string]LabelValue`) and
  `LabelValue`, built with `Label("a")` or `LabelList("a", "b")` and read with `Value()`,
  `Values()`, `Has()`, `IsList()`, `String()`; `StringLabels(map[string]string)` converts an old
  map. `User.Labels`, `InvitationInfo.Labels`, `UserInvitation.Labels`, `SessionClaims.Labels`,
  `CreateUserInput.Labels`, `CreateInvitationInput.Labels` and `BulkInvitationsInput.Labels`
  were `map[string]string` and are now `Labels`. Before, decoding a user, an invitation or a
  token with a list-valued label (a label group with selection "multiple") returned an error.
  Migration: `Labels: foxlogin.StringLabels(m)` or `foxlogin.Labels{"k": foxlogin.Label("v")}`
  to write, `u.Labels["k"].String()` to read.

## [0.9.0] - 2026-12-04

This release covers the JavaScript SDK 0.7.0, 0.8.0 and 0.9.0 (this SDK skipped 0.7.0 and
0.8.0).

### Added

- Two-factor setup: `Client.SetupTotp(ctx, SetupTotpInput{MFAToken})` (secret and
  `otpauth://` URL), `Client.EnableTotp(ctx, EnableTotpInput{Code, MFAToken})` (recovery
  codes, empty when the application turned them off) and `Client.DisableTotp(ctx,
  DisableTotpInput{Code})`. Without `MFAToken` they use the signed-in user's access token at
  the session's region.
- Sign-in can return `mfa_setup_required` (application 2FA policy "required"):
  `SignInResult.MFASetupRequired` with `MFAToken`; `SetupTotp` and `EnableTotp` with that
  `MFAToken` finish the sign-in (the session is stored, `TotpEnabled.User` is set).
- `SignInResult.Status` (`signed_in`, `mfa_required`, `mfa_setup_required`).
- Google: `Client.HandleGoogleRedirect(ctx, query, expectedState)` handles the redirect query
  (state check, `fox_error`, code exchange at `fox_region`) and reports `country_required` or
  `profile_required` with `Fields` and `Country` (from `fox_fields`, `fox_country`).
  `CompleteGoogleSignUpInput` gains `Profile`; `Country` is optional when the redirect carried
  one, and a malformed `Profile["phone"]` is rejected with `invalid_field` before sending.
- `Client.CheckIP(ctx)`: the visitor's IP country and whether the application allows sign-up
  and sign-in from there (`GET /v1/client/ip`). The server refuses with
  `ip_country_not_allowed` (403).
- SMS sign-in: `Client.SendSmsCode(ctx, SendSmsCodeInput{Phone})` and
  `Client.SignInWithSms(ctx, SignInWithSmsInput{Phone, Code})`. The number is validated and
  normalised first (`invalid_field`), then located (`POST /v1/client/locate {phone}`, cached)
  so the code is sent and checked at the user's region.

## [0.6.0] - 2026-12-04

This SDK skipped 0.5.0; the profile calls the JavaScript SDK added in 0.5.0 are part of this
release.

### Added

- Multi-region: users are stored in their country's region. `SignUp` sends to the region of
  `Country` (retried once at the host a `409 wrong_region` names); `SignIn`, `VerifySignUp`,
  email codes and password reset ask `POST /v1/client/locate` first (cached per address);
  refresh, sign-out and profile calls go to the session's region (stored with the session);
  `VerifyMfa` goes to the region that asked for the second factor. New
  `Client.RegionForCountry(ctx, country)`, `ClientOptions.RegionHosts` (overrides per region)
  and `AppConfig.Regions`. `GetAppConfig` is cached (a failed fetch is not).
- `Client.ExchangeGoogleCodeInRegion(ctx, code, region)` exchanges the Google `fox_code` at the
  `fox_region` of the redirect URI.
- Validators `IsValidEmail`, `NormalizePhone`, `IsValidPhone` (international numbers with the
  country code) and `IsValidUsername`. `SignUp` rejects a malformed email (`invalid_email`) or
  `Profile["phone"]` (`invalid_field`) with `Status` 0 before sending anything.
- `Client.CheckAvailability(ctx, CheckAvailabilityInput{Field, Value})` for usernames and phone
  numbers.
- `Client.GetProfile(ctx)` and `Client.UpdateProfile(ctx, UpdateProfileInput{Name, Profile})`:
  the signed-in user reads and changes their own details (only fields the application marks
  "user can edit"); the stored user is updated and `OnChange` listeners are notified. Both
  return `signed_out` (401) when no one is signed in.

### Changed

- `ClientOptions.BaseURL` now overrides the entry region (the region of the publishable key)
  only; other regions use their own hosts unless set in `RegionHosts`.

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
