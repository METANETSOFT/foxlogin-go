package foxlogin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

var publishableKeyRegion = regexp.MustCompile(`^pk_(?:live|test)_([a-z]{2})_`)

// RegionFromPublishableKey extracts the region from a publishable key such as
// "pk_live_eu_abc123" ("eu"). It returns an *Error (code "invalid_publishable_key") when the
// key does not match the expected shape.
func RegionFromPublishableKey(key string) (string, error) {
	m := publishableKeyRegion.FindStringSubmatch(key)
	if m == nil {
		return "", &Error{Status: 0, Code: "invalid_publishable_key", Message: "the publishable key must look like pk_live_<region>_..."}
	}
	return m[1], nil
}

// SessionStorage is where the client keeps the session (refresh token and user) between runs.
// Implementations must be safe for concurrent use.
type SessionStorage interface {
	Get(ctx context.Context, key string) (value string, ok bool, err error)
	Set(ctx context.Context, key, value string) error
	Remove(ctx context.Context, key string) error
}

// NewMemoryStorage returns a SessionStorage that keeps the session in memory only: it is lost
// when the process exits. This is the default, and the right choice unless the platform offers
// durable secure storage (Keychain, Android Keystore, ...).
func NewMemoryStorage() SessionStorage {
	return &memoryStorage{data: map[string]string{}}
}

type memoryStorage struct {
	mu   sync.Mutex
	data map[string]string
}

func (m *memoryStorage) Get(_ context.Context, key string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[key]
	return v, ok, nil
}

func (m *memoryStorage) Set(_ context.Context, key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[key] = value
	return nil
}

func (m *memoryStorage) Remove(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
	return nil
}

// AuthState describes whether the client is signed in, and as whom. It is passed to every
// listener registered with OnChange.
type AuthState struct {
	SignedIn bool
	User     *User
}

// ClientOptions configures a Client.
type ClientOptions struct {
	// PublishableKey is the "pk_live_<region>_..." key from the dashboard. The region is read
	// from it; the developer never passes a region directly.
	PublishableKey string
	// BaseURL overrides the region host derived from PublishableKey. Used for tests and
	// self-hosting.
	BaseURL string
	// Storage is where the session is persisted. Defaults to NewMemoryStorage().
	Storage SessionStorage
	// HTTPClient is the HTTP client used for requests. Defaults to http.DefaultClient.
	HTTPClient *http.Client
}

type storedSession struct {
	User         User      `json:"user"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// Client is the end-user part of the Fox Login SDK: sign-up, sign-in and session management,
// authenticated with a publishable key. Create one Client per application.
type Client struct {
	baseURL    string
	key        string
	storage    SessionStorage
	httpClient *http.Client
	storageKey string

	mu       sync.Mutex
	session  *storedSession
	loaded   bool
	inflight *inflightRefresh

	listenersMu sync.Mutex
	listeners   map[int]func(AuthState)
	nextID      int
}

type inflightRefresh struct {
	done  chan struct{}
	token string
	err   error
}

// NewClient creates the end-user client. It returns an *Error if PublishableKey does not look
// like "pk_live_<region>_...".
func NewClient(opts ClientOptions) (*Client, error) {
	region, err := RegionFromPublishableKey(opts.PublishableKey)
	if err != nil {
		return nil, err
	}

	baseURL := opts.BaseURL
	if baseURL == "" {
		baseURL = fmt.Sprintf("https://%s.auth.foxlogin.app", region)
	}
	baseURL = strings.TrimRight(baseURL, "/")

	storage := opts.Storage
	if storage == nil {
		storage = NewMemoryStorage()
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	key := opts.PublishableKey
	storageKey := "foxlogin:" + key
	if len(storageKey) > 32 {
		storageKey = storageKey[:32]
	}

	return &Client{
		baseURL:    baseURL,
		key:        key,
		storage:    storage,
		httpClient: httpClient,
		storageKey: storageKey,
		listeners:  map[int]func(AuthState){},
	}, nil
}

// BaseURL is the region host this client talks to.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// State returns the current auth state without making a network call.
func (c *Client) State() AuthState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stateLocked()
}

func (c *Client) stateLocked() AuthState {
	if c.session == nil {
		return AuthState{SignedIn: false}
	}
	u := c.session.User
	return AuthState{SignedIn: true, User: &u}
}

// OnChange registers a listener invoked on sign-in, sign-up verification, refresh and sign-out.
// It returns a function that unsubscribes the listener.
func (c *Client) OnChange(fn func(AuthState)) func() {
	c.listenersMu.Lock()
	id := c.nextID
	c.nextID++
	c.listeners[id] = fn
	c.listenersMu.Unlock()
	return func() {
		c.listenersMu.Lock()
		delete(c.listeners, id)
		c.listenersMu.Unlock()
	}
}

func (c *Client) emit(state AuthState) {
	c.listenersMu.Lock()
	fns := make([]func(AuthState), 0, len(c.listeners))
	for _, fn := range c.listeners {
		fns = append(fns, fn)
	}
	c.listenersMu.Unlock()
	for _, fn := range fns {
		fn(state)
	}
}

func (c *Client) ensureLoaded(ctx context.Context) error {
	c.mu.Lock()
	if c.loaded {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()

	raw, ok, err := c.storage.Get(ctx, c.storageKey)
	if err != nil {
		return &Error{Status: 0, Code: "storage_error", Message: fmt.Sprintf("could not read session storage: %v", err)}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loaded {
		return nil
	}
	if ok && raw != "" {
		var s storedSession
		if err := json.Unmarshal([]byte(raw), &s); err == nil {
			c.session = &s
		}
	}
	c.loaded = true
	return nil
}

func (c *Client) save(ctx context.Context, user User, t TokenPair) error {
	s := &storedSession{
		User:         user,
		AccessToken:  t.AccessToken,
		RefreshToken: t.RefreshToken,
		ExpiresAt:    time.Now().Add(time.Duration(t.ExpiresIn) * time.Second),
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return &Error{Status: 0, Code: "storage_error", Message: fmt.Sprintf("could not encode session: %v", err)}
	}
	if err := c.storage.Set(ctx, c.storageKey, string(raw)); err != nil {
		return &Error{Status: 0, Code: "storage_error", Message: fmt.Sprintf("could not write session storage: %v", err)}
	}

	c.mu.Lock()
	c.session = s
	c.loaded = true
	c.mu.Unlock()

	c.emit(AuthState{SignedIn: true, User: &user})
	return nil
}

func (c *Client) clear(ctx context.Context) error {
	c.mu.Lock()
	had := c.session != nil
	c.session = nil
	c.loaded = true
	c.mu.Unlock()

	if err := c.storage.Remove(ctx, c.storageKey); err != nil {
		return &Error{Status: 0, Code: "storage_error", Message: fmt.Sprintf("could not clear session storage: %v", err)}
	}
	if had {
		c.emit(AuthState{SignedIn: false})
	}
	return nil
}

func (c *Client) post(ctx context.Context, path string, body, out any) error {
	return doRequest(ctx, c.httpClient, http.MethodPost, c.baseURL+path, map[string]string{
		"X-Fox-Publishable-Key": c.key,
	}, body, out)
}

// GetAppConfig returns the application's public configuration: name, region, which sign-in
// methods are on, the providers and the user fields the sign-up form should show (off /
// optional / required).
func (c *Client) GetAppConfig(ctx context.Context) (*AppConfig, error) {
	var out AppConfig
	if err := doRequest(ctx, c.httpClient, http.MethodGet, c.baseURL+"/v1/client/app", map[string]string{
		"X-Fox-Publishable-Key": c.key,
	}, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GoogleSignInURLInput is the input for GoogleSignInURL.
type GoogleSignInURLInput struct {
	// RedirectURI must be one of the application's redirect URLs.
	RedirectURI string
	// State is returned unchanged on the redirect URI. Keep it in the user's session and
	// compare it on return. Optional.
	State string
	// Country (ISO 3166-1 alpha-2) is used when Google sign-in creates a new user. Optional.
	Country string
}

// GoogleSignInURL returns the URL that starts Google sign-in; redirect the browser to it. Fox
// Login picks the Google app itself (its own, or the application's own when set up in the
// dashboard), so the URL is the same in both modes.
func (c *Client) GoogleSignInURL(in GoogleSignInURLInput) string {
	q := url.Values{}
	q.Set("publishable_key", c.key)
	q.Set("redirect_uri", in.RedirectURI)
	if in.State != "" {
		q.Set("state", in.State)
	}
	if in.Country != "" {
		q.Set("country", in.Country)
	}
	return c.baseURL + "/v1/oauth/google/start?" + q.Encode()
}

// ExchangeGoogleCode exchanges the fox_code query parameter on the redirect URI for a session,
// with the same result as SignIn (signed in, or MFARequired). When the return carries
// fox_status=country_required and fox_ticket instead, ask the user's country and call
// CompleteGoogleSignUp; fox_error means the sign-in did not finish.
func (c *Client) ExchangeGoogleCode(ctx context.Context, code string) (*SignInResult, error) {
	return c.completeSignIn(ctx, "/v1/client/oauth/token", map[string]any{"code": code})
}

// CompleteGoogleSignUpInput is the payload for CompleteGoogleSignUp.
type CompleteGoogleSignUpInput struct {
	Ticket  string // fox_ticket from the redirect URI
	Country string // ISO 3166-1 alpha-2
}

// CompleteGoogleSignUp creates a new Google user's account in the chosen country and signs in.
func (c *Client) CompleteGoogleSignUp(ctx context.Context, in CompleteGoogleSignUpInput) (*SignInResult, error) {
	return c.completeSignIn(ctx, "/v1/client/oauth/complete", map[string]any{
		"ticket":  in.Ticket,
		"country": in.Country,
	})
}

// SignUpInput is the payload for SignUp.
type SignUpInput struct {
	Email    string
	Password string
	// Country is an ISO 3166-1 alpha-2 code. Required.
	Country string
	Name    string // optional
	// Profile holds the values of the application's user fields (see GetAppConfig). Optional.
	Profile map[string]any
}

// SignUpResult is the result of SignUp: always {Status: "verification_sent"}.
type SignUpResult struct {
	Status string `json:"status"`
}

// SignUp registers a new user. It always resolves to {Status: "verification_sent"}, including
// when the email address already has an account, so sign-up cannot be used to enumerate
// accounts.
func (c *Client) SignUp(ctx context.Context, in SignUpInput) (*SignUpResult, error) {
	var out SignUpResult
	body := map[string]any{
		"email":    in.Email,
		"password": in.Password,
		"country":  in.Country,
		"name":     nullableString(in.Name),
	}
	if in.Profile != nil {
		body["profile"] = in.Profile
	}
	err := c.post(ctx, "/v1/client/sign_up", body, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifySignUpInput is the payload for VerifySignUp.
type VerifySignUpInput struct {
	Email string
	Code  string
}

// SignInResult is the result of a sign-in-shaped call (SignIn, VerifySignUp, SignInWithCode,
// ConfirmPasswordReset): either the user is signed in (User set, session stored) or the account
// has two-factor authentication on and a second factor is required (MFARequired true, MFAToken
// set, nothing stored). Call VerifyMfa with MFAToken to finish the sign-in.
type SignInResult struct {
	User        *User
	MFARequired bool
	MFAToken    string
}

// signInResponse mirrors the wire shape of every sign-in-shaped endpoint: either a Session, or
// {"status": "mfa_required", "mfa_token": "..."}.
type signInResponse struct {
	Status   string `json:"status"`
	MfaToken string `json:"mfa_token"`
	User     User   `json:"user"`
	TokenPair
}

func (c *Client) completeSignIn(ctx context.Context, path string, body map[string]any) (*SignInResult, error) {
	var resp signInResponse
	if err := c.post(ctx, path, body, &resp); err != nil {
		return nil, err
	}
	if resp.Status == "mfa_required" {
		return &SignInResult{MFARequired: true, MFAToken: resp.MfaToken}, nil
	}
	if err := c.save(ctx, resp.User, resp.TokenPair); err != nil {
		return nil, err
	}
	user := resp.User
	return &SignInResult{User: &user}, nil
}

// VerifySignUp confirms the verification code sent by SignUp. On success it stores the new
// session and returns the signed-in user; if the account has two-factor authentication on, it
// returns a result with MFARequired set and stores nothing.
func (c *Client) VerifySignUp(ctx context.Context, in VerifySignUpInput) (*SignInResult, error) {
	return c.completeSignIn(ctx, "/v1/client/sign_up/verify", map[string]any{
		"email": in.Email,
		"code":  in.Code,
	})
}

// SignInInput is the payload for SignIn.
type SignInInput struct {
	Email    string
	Password string
}

// SignIn authenticates a user, stores the session and returns the signed-in user; if the
// account has two-factor authentication on, it returns a result with MFARequired set and stores
// nothing — call VerifyMfa to finish signing in.
func (c *Client) SignIn(ctx context.Context, in SignInInput) (*SignInResult, error) {
	return c.completeSignIn(ctx, "/v1/client/sign_in", map[string]any{
		"email":    in.Email,
		"password": in.Password,
	})
}

// VerifyMfaInput is the payload for VerifyMfa.
type VerifyMfaInput struct {
	MFAToken string
	Code     string // a 6-digit TOTP code or a recovery code
}

// VerifyMfa finishes a sign-in that returned MFARequired, posting the TOTP (or recovery) code
// along with the MFA token. On success it stores the session and returns the signed-in user.
func (c *Client) VerifyMfa(ctx context.Context, in VerifyMfaInput) (*User, error) {
	var s Session
	if err := c.post(ctx, "/v1/client/sign_in/mfa", map[string]any{
		"mfa_token": in.MFAToken,
		"code":      in.Code,
	}, &s); err != nil {
		return nil, err
	}
	if err := c.save(ctx, s.User, s.TokenPair); err != nil {
		return nil, err
	}
	return &s.User, nil
}

// SendSignInCodeInput is the payload for SendSignInCode.
type SendSignInCodeInput struct {
	Email string
}

// SendSignInCode emails a one-time sign-in code. It always resolves to
// {Status: "code_sent"}.
func (c *Client) SendSignInCode(ctx context.Context, in SendSignInCodeInput) (*SignUpResult, error) {
	var out SignUpResult
	if err := c.post(ctx, "/v1/client/sign_in/email_code", map[string]any{"email": in.Email}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// SignInWithCodeInput is the payload for SignInWithCode.
type SignInWithCodeInput struct {
	Email string
	Code  string
}

// SignInWithCode signs in with the code emailed by SendSignInCode (passwordless).
func (c *Client) SignInWithCode(ctx context.Context, in SignInWithCodeInput) (*SignInResult, error) {
	return c.completeSignIn(ctx, "/v1/client/sign_in/email_code/verify", map[string]any{
		"email": in.Email,
		"code":  in.Code,
	})
}

// StartPasswordResetInput is the payload for StartPasswordReset.
type StartPasswordResetInput struct {
	Email string
}

// StartPasswordReset emails a password reset code. It always resolves to
// {Status: "code_sent"}.
func (c *Client) StartPasswordReset(ctx context.Context, in StartPasswordResetInput) (*SignUpResult, error) {
	var out SignUpResult
	if err := c.post(ctx, "/v1/client/password_reset", map[string]any{"email": in.Email}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ConfirmPasswordResetInput is the payload for ConfirmPasswordReset.
type ConfirmPasswordResetInput struct {
	Email    string
	Code     string
	Password string
}

// ConfirmPasswordReset sets the new password with the code emailed by StartPasswordReset, ends
// all other sessions and signs in.
func (c *Client) ConfirmPasswordReset(ctx context.Context, in ConfirmPasswordResetInput) (*SignInResult, error) {
	return c.completeSignIn(ctx, "/v1/client/password_reset/confirm", map[string]any{
		"email":    in.Email,
		"code":     in.Code,
		"password": in.Password,
	})
}

// GetToken returns a valid access token, refreshing first when the stored one expires within
// 60 seconds. It returns ("", nil) when signed out. Concurrent calls share a single in-flight
// refresh: refresh tokens rotate, so two parallel refreshes would otherwise be detected by the
// server as token reuse and end the session.
func (c *Client) GetToken(ctx context.Context) (string, error) {
	if err := c.ensureLoaded(ctx); err != nil {
		return "", err
	}

	c.mu.Lock()
	s := c.session
	c.mu.Unlock()
	if s == nil {
		return "", nil
	}
	if time.Until(s.ExpiresAt) > 60*time.Second {
		return s.AccessToken, nil
	}
	return c.Refresh(ctx)
}

// Refresh forces a token refresh, sharing a single in-flight request with any concurrent
// caller (see GetToken). It clears the session and returns ("", nil) when the server reports
// the refresh token as invalid (HTTP 401).
func (c *Client) Refresh(ctx context.Context) (string, error) {
	c.mu.Lock()
	if f := c.inflight; f != nil {
		c.mu.Unlock()
		<-f.done
		return f.token, f.err
	}
	f := &inflightRefresh{done: make(chan struct{})}
	c.inflight = f
	c.mu.Unlock()

	token, err := c.doRefresh(ctx)

	f.token, f.err = token, err
	close(f.done)

	c.mu.Lock()
	c.inflight = nil
	c.mu.Unlock()

	return token, err
}

func (c *Client) doRefresh(ctx context.Context) (string, error) {
	if err := c.ensureLoaded(ctx); err != nil {
		return "", err
	}
	c.mu.Lock()
	s := c.session
	c.mu.Unlock()
	if s == nil {
		return "", nil
	}

	var t TokenPair
	err := c.post(ctx, "/v1/client/token", map[string]any{"refresh_token": s.RefreshToken}, &t)
	if err != nil {
		var fe *Error
		if errors.As(err, &fe) && fe.Status == 401 {
			if clearErr := c.clear(ctx); clearErr != nil {
				return "", clearErr
			}
			return "", nil
		}
		return "", err
	}

	if err := c.save(ctx, s.User, t); err != nil {
		return "", err
	}
	return t.AccessToken, nil
}

// SignOut ends the session on the server, then clears it locally regardless of whether the
// server call succeeds (a network failure should not leave the device unable to sign out).
func (c *Client) SignOut(ctx context.Context) error {
	if err := c.ensureLoaded(ctx); err != nil {
		return err
	}
	c.mu.Lock()
	s := c.session
	c.mu.Unlock()

	if err := c.clear(ctx); err != nil {
		return err
	}
	if s != nil {
		_ = c.post(ctx, "/v1/client/sign_out", map[string]any{"refresh_token": s.RefreshToken}, nil)
	}
	return nil
}

func nullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}
