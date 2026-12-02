# foxlogin-go

Go SDK for [Fox Login](https://foxlogin.app): end-user sign-up/sign-in sessions, server-side
token verification, and a management (admin) API client.

## Install

```sh
go get github.com/METANETSOFT/foxlogin-go
```

Requires Go 1.22+.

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

`SignIn`, `VerifySignUp`, `SignInWithCode` and `ConfirmPasswordReset` all return a
`*foxlogin.SignInResult` with this same shape: either `User` is set (and the session stored),
or `MFARequired` is true and `MFAToken` holds the token to pass to `VerifyMfa` — nothing is
stored until `VerifyMfa` succeeds.

Passwordless sign-in and password reset follow the same pattern:

```go
client.SendSignInCode(ctx, foxlogin.SendSignInCodeInput{Email: "a@b.com"})       // always "code_sent"
result, err := client.SignInWithCode(ctx, foxlogin.SignInWithCodeInput{Email: "a@b.com", Code: "123456"})

client.StartPasswordReset(ctx, foxlogin.StartPasswordResetInput{Email: "a@b.com"}) // always "code_sent"
result, err = client.ConfirmPasswordReset(ctx, foxlogin.ConfirmPasswordResetInput{
	Email: "a@b.com", Code: "654321", Password: "new-s3cret!",
})
```

`NewClient` defaults to in-memory session storage. Implement `foxlogin.SessionStorage` to
persist the session (Keychain, Android Keystore, an encrypted file, ...), and pass it as
`ClientOptions.Storage`.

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

### net/http middleware

```go
func RequireFoxLoginAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if token == "" {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}

		claims, err := foxlogin.VerifyToken(r.Context(), token, foxlogin.VerifyOptions{
			ApplicationID: os.Getenv("FOXLOGIN_APPLICATION_ID"),
		})
		if err != nil {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}

		ctx := context.WithValue(r.Context(), userClaimsKey, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
```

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
app, err := org.Applications.Create(ctx, foxlogin.CreateApplicationInput{Name: "Anka Market", Region: "TR"})
```

## Errors

Every failing call returns a `*foxlogin.Error` (works with `errors.As`) carrying `Status`,
`Code`, `Message`, `Retryable`, `RetryAfter` (seconds, from `Retry-After`), `Region` and
`Details`.

## Testing

```sh
go vet ./...
go test -race ./...
```

Tests use `httptest` (no network) and a locally generated Ed25519 key pair for token
verification — nothing talks to the live service.

## License

MIT, see [LICENSE](./LICENSE).
