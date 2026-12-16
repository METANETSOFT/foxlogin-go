package server

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/METANETSOFT/foxlogin-go/internal/core"
)

// AdminManagementBaseURL is the built-in Management API host, used until the discovery
// document (its management_api) has been read.
const AdminManagementBaseURL = Issuer

// Application is a Fox Login application (tenant project) as returned by the management API.
type Application struct {
	ID                 string             `json:"id"`
	Name               string             `json:"name"`
	Region             string             `json:"region"`
	MultiRegion        bool               `json:"multi_region"`
	Block              string             `json:"block"`
	Sector             *string            `json:"sector"`
	UserCountries      []string           `json:"user_countries"`
	CountryRestriction CountryRestriction `json:"country_restriction"`
	PublishableKey     string             `json:"publishable_key"`
	CreatedAt          string             `json:"created_at"`
	// TokenAlg is the signature algorithm of the application's session tokens: "EdDSA" or
	// "ML-DSA-44". Empty on older servers.
	TokenAlg string `json:"token_alg,omitempty"`
	// Settings added with the 0.10 contract, as the API sends them. Nil on older servers.
	Token         map[string]any `json:"token,omitempty"`
	PasswordReset map[string]any `json:"password_reset,omitempty"`
	SignUp        map[string]any `json:"sign_up,omitempty"`
	Passkeys      map[string]any `json:"passkeys,omitempty"`
	Hosted        map[string]any `json:"hosted,omitempty"`
	RedirectURLs  []string       `json:"redirect_urls,omitempty"`
	// SignIn holds the sign-in settings as the API sends them (since contract 0.11 with
	// "username"). Nil on older servers.
	SignIn map[string]any `json:"sign_in,omitempty"`
}

// Options configures a FoxLoginServer. AdminOptions is the same type under its earlier name.
type Options struct {
	// APIKey is a secret key ("sk_live_...") for one application, or an organization API key
	// ("fk_live_...") for all applications. Creating applications needs an organization key.
	// Keep it on the server; never ship it to a client.
	APIKey string
	// SecretKey is the same as APIKey and reads well with FOXLOGIN_SECRET_KEY. When both are
	// set, SecretKey wins.
	SecretKey string
	// BaseURL pins the Management API host (the discovery document's management_api
	// otherwise) and is where the document is read from. Used for tests and self-hosting.
	// Default: the FOXLOGIN_BASE_URL environment variable when set (and no DiscoveryURL).
	BaseURL string
	// DiscoveryURL is where the discovery document is read from (a host, or the full URL of
	// the document). Default: BaseURL, else FOXLOGIN_BASE_URL, else https://api.foxlogin.app.
	DiscoveryURL string
	// AllowedHosts lets the discovery document name hosts outside foxlogin.app (see
	// frontend.Options.AllowedHosts).
	AllowedHosts []string
	// HTTPClient is the HTTP client used for requests. Defaults to http.DefaultClient.
	HTTPClient *http.Client
}

// FoxLoginServer is the Management API client: applications and users, authenticated with a
// secret key ("sk_live_...", one application) or an organization API key ("fk_live_...", all
// applications). Use it only on the server. AdminClient is the same type under its earlier
// name.
type FoxLoginServer struct {
	// base is BaseURL; "" means the discovery document's management_api.
	base       string
	discovery  *core.Discovery
	key        string
	httpClient *http.Client

	Applications ApplicationsService
	Users        UsersService
	Invitations  InvitationsService
	Providers    ProvidersService
	Tokens       TokensService
	Organization OrganizationService
	Links        LinksService
}

// New creates the Management API client. It returns an *Error with code "invalid_api_key" if
// the key starts with neither "sk_" nor "fk_".
func New(opts Options) (*FoxLoginServer, error) {
	key := opts.APIKey
	if opts.SecretKey != "" {
		key = opts.SecretKey
	}
	if !strings.HasPrefix(key, "sk_") && !strings.HasPrefix(key, "fk_") {
		return nil, &Error{
			Status:  0,
			Code:    "invalid_api_key",
			Message: "Use a secret key (sk_live_…) or an organization API key (fk_live_…).",
		}
	}

	base := strings.TrimRight(opts.BaseURL, "/")
	// FOXLOGIN_BASE_URL is the Management API base (and where the document is read) when
	// neither BaseURL nor DiscoveryURL is given.
	env := ""
	if base == "" && opts.DiscoveryURL == "" {
		env = core.EnvBaseURL()
		base = env
	}
	discoveryBase := opts.DiscoveryURL
	if discoveryBase == "" {
		discoveryBase = base
	}
	if discoveryBase == "" {
		discoveryBase = DefaultDiscoveryBaseURL
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	c := &FoxLoginServer{
		base:       base,
		key:        key,
		httpClient: httpClient,
		discovery:  core.NewDiscovery(discoveryBase, core.NewHostPolicy([]string{opts.BaseURL, opts.DiscoveryURL, env}, opts.AllowedHosts), nil),
	}
	c.Applications = ApplicationsService{c: c}
	c.Users = UsersService{c: c}
	c.Invitations = InvitationsService{c: c}
	c.Providers = ProvidersService{c: c}
	c.Tokens = TokensService{c: c}
	c.Organization = OrganizationService{c: c}
	c.Links = LinksService{c: c}
	return c, nil
}

// call performs a typed method's call: path is its built-in path under /v1; the operation's
// method, path and host come from the discovery document.
func (c *FoxLoginServer) call(ctx context.Context, method, path string, body, out any) error {
	doc := c.discovery.Get(ctx, c.httpClient)
	m, p := core.Resolve(doc, method, "/v1"+path)
	return core.DoRequest(ctx, c.httpClient, m, c.host(doc)+p, map[string]string{
		"Authorization": "Bearer " + c.key,
	}, body, out)
}

func (c *FoxLoginServer) host(doc DiscoveryDocument) string {
	if c.base != "" {
		return c.base
	}
	return doc.ManagementAPI
}

// GetDiscovery returns the discovery document in use (see frontend.FoxLoginFrontend.GetDiscovery).
func (c *FoxLoginServer) GetDiscovery(ctx context.Context) DiscoveryDocument {
	return c.discovery.Get(ctx, c.httpClient)
}

// Request sends any Management API operation of the discovery document by its name
// (operationId in the API reference), also one newer than this package, with the key as
// Bearer, and decodes the answer into out (which may be nil):
//
//	err := srv.Request(ctx, "users.sessions.revoke_all", server.RequestOptions{
//		Params: map[string]string{"app_id": "app_…", "user_id": "usr_…"},
//	}, nil)
//
// {name} placeholders of the path come from opts.Params (URL-encoded). An end-user operation
// fails with wrong_server.
func (c *FoxLoginServer) Request(ctx context.Context, operation string, opts RequestOptions, out any) error {
	doc := c.discovery.Get(ctx, c.httpClient)
	op, err := core.OperationOf(doc, operation)
	if err != nil {
		return err
	}
	if op.Server != "management" {
		return &Error{Status: 0, Code: "wrong_server", Message: fmt.Sprintf("%q is not a Management API operation (server %q).", operation, op.Server), Details: map[string]any{"server": op.Server}}
	}
	path, err := core.FillPath(op, opts.Params, opts.Query)
	if err != nil {
		return err
	}
	return core.DoRequest(ctx, c.httpClient, op.Method, c.host(doc)+path, map[string]string{
		"Authorization": "Bearer " + c.key,
	}, opts.Body, out)
}

// ApplicationsService is FoxLoginServer.Applications.
type ApplicationsService struct{ c *FoxLoginServer }

// CreateApplicationInput is the payload for ApplicationsService.Create.
type CreateApplicationInput struct {
	Name               string
	Region             string // "EU" or "TR"
	Sector             string // optional
	UserCountries      []string
	CountryRestriction *CountryRestriction // optional
	// TokenAlg is the signature algorithm of the session tokens: AlgEdDSA (the server's
	// default) or AlgMLDSA44. Optional; sent only when set.
	TokenAlg string
}

// Create creates a new application.
func (s ApplicationsService) Create(ctx context.Context, in CreateApplicationInput) (*Application, error) {
	userCountries := in.UserCountries
	if userCountries == nil {
		userCountries = []string{}
	}
	var out Application
	body := map[string]any{
		"name":                in.Name,
		"region":              in.Region,
		"sector":              core.NullableString(in.Sector),
		"user_countries":      userCountries,
		"country_restriction": in.CountryRestriction,
	}
	core.SetIf(body, "token_alg", in.TokenAlg)
	if err := s.c.call(ctx, http.MethodPost, "/applications", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// List lists the applications the key reaches: all of them with an organization API key, only
// its own application with a secret key.
func (s ApplicationsService) List(ctx context.Context) ([]Application, error) {
	var out struct {
		Data []Application `json:"data"`
	}
	if err := s.c.call(ctx, http.MethodGet, "/applications", nil, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

// Get fetches one application by id.
func (s ApplicationsService) Get(ctx context.Context, appID string) (*Application, error) {
	var out Application
	if err := s.c.call(ctx, http.MethodGet, "/applications/"+url.PathEscape(appID), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateApplicationSignIn is the sign_in part of UpdateApplicationInput. It is merged into the
// stored value; nil fields are not sent and stay as they are. At least one way to sign in must
// stay on (422 no_sign_in_method).
type UpdateApplicationSignIn struct {
	Password  *bool // password sign-in, sign-up and reset
	EmailCode *bool // passwordless sign-in with an emailed code
	MagicLink *bool // sign-in with a link sent by email
	// Username lets password sign-in take the username (since contract 0.11). Turning it on
	// needs the "username" user field on: 400 username_field_off otherwise.
	Username *bool
	// MergeSameEmail is chosen when the application is created; another value is
	// 400 immutable_setting.
	MergeSameEmail *bool
	EmailDelivery  string // "foxlogin" or "api"; "" is not sent
	SMS            *bool  // passwordless sign-in with an SMS code
	SMSDelivery    string // "foxlogin" or "api"; "" is not sent
}

// UpdateApplicationIdentifiers is the identifiers part of UpdateApplicationInput. Nil fields
// are not sent. The multi_* options need Pro or higher (402 plan_limit).
type UpdateApplicationIdentifiers struct {
	MultiEmail    *bool
	MultiPhone    *bool
	MultiUsername *bool
	// DefaultCallingCode is the country calling code (digits, e.g. "90") that turns a national
	// number into E.164. A pointer to "" sends null and removes it.
	DefaultCallingCode *string
	// RecoveryOptional: only for username-only applications.
	RecoveryOptional *bool
}

// UpdateApplicationPassword is the password policy (PasswordRules) of UpdateApplicationInput.
// Nil fields are not sent.
type UpdateApplicationPassword struct {
	MinLength        *int // 8 to 128
	RequireDigit     *bool
	RequireMixedCase *bool
	RequireSymbol    *bool
	LeakedCheck      *bool // refuse passwords from known data breaches
}

// UpdateApplicationLockout is the automatic lock of password sign-in (Lockout) of
// UpdateApplicationInput. Nil fields are not sent.
type UpdateApplicationLockout struct {
	Enabled       *bool
	MaxAttempts   *int // 3 to 20
	WindowMinutes *int // 1 to 1440
	LockMinutes   *int // 1 to 1440
}

// UpdateApplicationSession is how long sessions last (SessionRules) of UpdateApplicationInput.
// Nil fields are not sent.
type UpdateApplicationSession struct {
	LifetimeMinutes *int // 60 to 129600
	// IdleTimeoutMinutes is 5 to 43200. A pointer to 0 sends null: no idle timeout.
	IdleTimeoutMinutes *int
}

// UpdateApplicationPasswordReset is the password_reset part of UpdateApplicationInput.
type UpdateApplicationPasswordReset struct {
	Method string // "code" or "link"; "" is not sent
	// RedirectURL must be one of redirect_urls. A pointer to "" sends null and removes it.
	RedirectURL *string
}

// UpdateApplicationSignUp is the sign_up part of UpdateApplicationInput.
type UpdateApplicationSignUp struct {
	Mode string // "public" or "invitation_only"; "" is not sent
}

// UpdateApplicationMFA is the mfa part of UpdateApplicationInput. Nil fields are not sent.
type UpdateApplicationMFA struct {
	Policy        string // "off", "optional" or "required"; "" is not sent
	RecoveryCodes *bool
	SMS           *bool
	Email         *bool
}

// UpdateApplicationInput is the payload for ApplicationsService.Update
// (ApplicationUpdateInput of the API). Empty / nil fields are not sent and are left as they
// are. The map fields are sent as given, under the API's names (see the API reference for
// their keys): UserFields (user_fields), SignInRedirects (sign_in_redirects), SMS (sms),
// Hosted (hosted), CountryRestriction (country_restriction, replaced as a whole), Providers
// (providers), Captcha (captcha) and Passkeys (passkeys).
type UpdateApplicationInput struct {
	Name string
	// Description is shown on the application's card; a pointer to "" removes it.
	Description *string
	Region      string // must equal the application's entry region
	Sector      string
	TokenAlg    string // AlgEdDSA or AlgMLDSA44
	UserFields  map[string]any
	Identifiers *UpdateApplicationIdentifiers
	SignIn      *UpdateApplicationSignIn
	Password    *UpdateApplicationPassword
	Lockout     *UpdateApplicationLockout
	Session     *UpdateApplicationSession
	// BlockDisposableEmail refuses addresses of disposable e-mail services (400 disposable_email).
	BlockDisposableEmail *bool
	PasswordReset        *UpdateApplicationPasswordReset
	SignInRedirects      map[string]any
	SignUp               *UpdateApplicationSignUp
	MFA                  *UpdateApplicationMFA
	// RedirectURLs replaces the whole list when non-nil; an empty non-nil slice sends [].
	RedirectURLs []string
	// AllowedOrigins are the browser origins allowed to use the publishable key (at most 20).
	// Non-nil replaces the list; an empty non-nil slice sends [] and allows every origin.
	AllowedOrigins     []string
	SMS                map[string]any
	Hosted             map[string]any
	CountryRestriction map[string]any
	Providers          map[string]any
	Captcha            map[string]any
	Passkeys           map[string]any
}

func setPtr[T any](body map[string]any, key string, v *T) {
	if v != nil {
		body[key] = *v
	}
}

// setNullable sends null for a pointer to the zero value, the value otherwise.
func setNullable[T comparable](body map[string]any, key string, v *T) {
	if v == nil {
		return
	}
	var zero T
	if *v == zero {
		body[key] = nil
	} else {
		body[key] = *v
	}
}

func setMap(body map[string]any, key string, v map[string]any) {
	if v != nil {
		body[key] = v
	}
}

func (in UpdateApplicationInput) body() map[string]any {
	body := map[string]any{}
	core.SetIf(body, "name", in.Name)
	setPtr(body, "description", in.Description)
	core.SetIf(body, "region", in.Region)
	core.SetIf(body, "sector", in.Sector)
	core.SetIf(body, "token_alg", in.TokenAlg)
	setMap(body, "user_fields", in.UserFields)
	if v := in.Identifiers; v != nil {
		m := map[string]any{}
		setPtr(m, "multi_email", v.MultiEmail)
		setPtr(m, "multi_phone", v.MultiPhone)
		setPtr(m, "multi_username", v.MultiUsername)
		setNullable(m, "default_calling_code", v.DefaultCallingCode)
		setPtr(m, "recovery_optional", v.RecoveryOptional)
		body["identifiers"] = m
	}
	if v := in.SignIn; v != nil {
		m := map[string]any{}
		setPtr(m, "password", v.Password)
		setPtr(m, "email_code", v.EmailCode)
		setPtr(m, "magic_link", v.MagicLink)
		setPtr(m, "username", v.Username)
		setPtr(m, "merge_same_email", v.MergeSameEmail)
		core.SetIf(m, "email_delivery", v.EmailDelivery)
		setPtr(m, "sms", v.SMS)
		core.SetIf(m, "sms_delivery", v.SMSDelivery)
		body["sign_in"] = m
	}
	if v := in.Password; v != nil {
		m := map[string]any{}
		setPtr(m, "min_length", v.MinLength)
		setPtr(m, "require_digit", v.RequireDigit)
		setPtr(m, "require_mixed_case", v.RequireMixedCase)
		setPtr(m, "require_symbol", v.RequireSymbol)
		setPtr(m, "leaked_check", v.LeakedCheck)
		body["password"] = m
	}
	if v := in.Lockout; v != nil {
		m := map[string]any{}
		setPtr(m, "enabled", v.Enabled)
		setPtr(m, "max_attempts", v.MaxAttempts)
		setPtr(m, "window_minutes", v.WindowMinutes)
		setPtr(m, "lock_minutes", v.LockMinutes)
		body["lockout"] = m
	}
	if v := in.Session; v != nil {
		m := map[string]any{}
		setPtr(m, "lifetime_minutes", v.LifetimeMinutes)
		setNullable(m, "idle_timeout_minutes", v.IdleTimeoutMinutes)
		body["session"] = m
	}
	setPtr(body, "block_disposable_email", in.BlockDisposableEmail)
	if v := in.PasswordReset; v != nil {
		m := map[string]any{}
		core.SetIf(m, "method", v.Method)
		setNullable(m, "redirect_url", v.RedirectURL)
		body["password_reset"] = m
	}
	setMap(body, "sign_in_redirects", in.SignInRedirects)
	if v := in.SignUp; v != nil {
		m := map[string]any{}
		core.SetIf(m, "mode", v.Mode)
		body["sign_up"] = m
	}
	if v := in.MFA; v != nil {
		m := map[string]any{}
		core.SetIf(m, "policy", v.Policy)
		setPtr(m, "recovery_codes", v.RecoveryCodes)
		setPtr(m, "sms", v.SMS)
		setPtr(m, "email", v.Email)
		body["mfa"] = m
	}
	if in.RedirectURLs != nil {
		body["redirect_urls"] = in.RedirectURLs
	}
	if in.AllowedOrigins != nil {
		body["allowed_origins"] = in.AllowedOrigins
	}
	setMap(body, "sms", in.SMS)
	setMap(body, "hosted", in.Hosted)
	setMap(body, "country_restriction", in.CountryRestriction)
	setMap(body, "providers", in.Providers)
	setMap(body, "captcha", in.Captcha)
	setMap(body, "passkeys", in.Passkeys)
	return body
}

// Update changes an application's settings (PATCH /v1/applications/{appId}); only the fields
// set in the input are sent.
func (s ApplicationsService) Update(ctx context.Context, appID string, in UpdateApplicationInput) (*Application, error) {
	var out Application
	if err := s.c.call(ctx, http.MethodPatch, appPath(appID), in.body(), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// TokensService is FoxLoginServer.Tokens.
type TokensService struct{ c *FoxLoginServer }

// TokenVerification is the answer of TokensService.Verify.
type TokenVerification struct {
	Valid bool   `json:"valid"`
	Alg   string `json:"alg"`
	// Claims are the token's claims as the API sends them.
	Claims map[string]any `json:"claims"`
}

// Verify asks Fox Login to verify an access token of the application
// (POST /v1/applications/{appId}/tokens/verify, scope users:read). An invalid token is an
// *Error with Status 401.
//
// Server only: Fox Login refuses it with 403 secret_key_in_browser when the request carries
// Origin or Sec-Fetch-Site, so never call it from a browser or app. It is a fallback for
// platforms that cannot verify an algorithm locally; local VerifyToken (EdDSA and ML-DSA-44)
// stays the default. Like local verification it does not check whether the session was
// revoked.
func (s TokensService) Verify(ctx context.Context, appID, token string) (*TokenVerification, error) {
	var out TokenVerification
	if err := s.c.call(ctx, http.MethodPost, appPath(appID)+"/tokens/verify", map[string]any{"token": token}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// OrganizationService is FoxLoginServer.Organization: calls about the organization of an
// organization API key ("fk_live_...").
type OrganizationService struct{ c *FoxLoginServer }

// ClaimLink is the answer of OrganizationService.ClaimLink.
type ClaimLink struct {
	// ClaimURL is the page where a person takes over the organization.
	ClaimURL string `json:"claim_url"`
}

// ClaimLink returns a link for a person to claim an organization an AI agent opened over MCP
// (POST /v1/claim-link, organization key only). Errors: 409 already_claimed,
// 404 not_agent_account.
func (s OrganizationService) ClaimLink(ctx context.Context) (*ClaimLink, error) {
	var out ClaimLink
	if err := s.c.call(ctx, http.MethodPost, "/claim-link", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UsersService is FoxLoginServer.Users.
type UsersService struct{ c *FoxLoginServer }

// CreateUserInput is the payload for UsersService.Create. Give at least one identifier: Email,
// Phone (E.164) or Username.
type CreateUserInput struct {
	Email    string
	Phone    string
	Username string
	Country  string
	Name     string // optional
	Labels   Labels // each value: Label("a") or LabelList("a", "b")
	Password string // optional
	// EmailVerified marks Email as verified (sent only with Email).
	EmailVerified bool
	// PhoneVerified marks Phone as verified (sent only with Phone).
	PhoneVerified bool
	// Profile holds values of the application's user fields. Optional.
	Profile map[string]any
}

// Create creates a user directly (no verification code). On a duplicate email it returns an
// *Error with Code "email_exists" and Details["user_id"] set to the existing user's id; a
// phone or username another account uses answers 409 identifier_taken. Without any identifier
// it returns missing_identifier (Status 0) before anything is sent.
func (s UsersService) Create(ctx context.Context, appID string, in CreateUserInput) (*User, error) {
	if in.Email == "" && in.Phone == "" && strings.TrimSpace(in.Username) == "" {
		return nil, &Error{Status: 0, Code: core.CodeMissingIdentifier, Message: "Give an email address, a phone number or a username."}
	}
	labels := in.Labels
	if labels == nil {
		labels = Labels{}
	}
	body := map[string]any{
		"country":  in.Country,
		"name":     core.NullableString(in.Name),
		"labels":   labels,
		"password": core.NullableString(in.Password),
	}
	if in.Email != "" {
		body["email"] = in.Email
		body["email_verified"] = in.EmailVerified
	}
	if in.Phone != "" {
		body["phone"] = in.Phone
		body["phone_verified"] = in.PhoneVerified
	}
	core.SetIf(body, "username", strings.TrimSpace(in.Username))
	if in.Profile != nil {
		body["profile"] = in.Profile
	}
	var out User
	if err := s.c.call(ctx, http.MethodPost, fmt.Sprintf("/applications/%s/users", url.PathEscape(appID)), body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListUsersInput filters UsersService.List. All fields are optional.
type ListUsersInput struct {
	// Q matches the email or the name (or a "usr_…" id).
	Q string
	// Email matches one address exactly.
	Email string
	// Status is "active", "locked" or "banned".
	Status  string
	Country string
	Region  string
	// Labels are "key:value" filters, e.g. "store:kadikoy".
	Labels []string
	// EmailVerified / PhoneVerified filter on the verified state, e.g. a pointer to false for
	// the users whose email (phone) is not verified.
	EmailVerified *bool
	PhoneVerified *bool
	// Sort is e.g. "-created_at" (the default).
	Sort   string
	Limit  int
	Cursor string
	// Count asks for the total (UserList.Total).
	Count bool
}

// UserList is one page of users.
type UserList struct {
	Data               []User   `json:"data"`
	NextCursor         *string  `json:"next_cursor"`
	Total              *int64   `json:"total,omitempty"`
	RegionsUnavailable []string `json:"regions_unavailable"`
	Partial            bool     `json:"partial"`
}

// List lists the application's users, across regions (GET /v1/applications/{appId}/users).
func (s UsersService) List(ctx context.Context, appID string, in ListUsersInput) (*UserList, error) {
	q := url.Values{}
	set := func(k, v string) {
		if v != "" {
			q.Set(k, v)
		}
	}
	set("q", in.Q)
	set("email", in.Email)
	set("status", in.Status)
	set("country", in.Country)
	set("region", in.Region)
	for _, l := range in.Labels {
		q.Add("label", l)
	}
	if in.EmailVerified != nil {
		q.Set("email_verified", fmt.Sprint(*in.EmailVerified))
	}
	if in.PhoneVerified != nil {
		q.Set("phone_verified", fmt.Sprint(*in.PhoneVerified))
	}
	set("sort", in.Sort)
	if in.Limit > 0 {
		q.Set("limit", fmt.Sprint(in.Limit))
	}
	set("cursor", in.Cursor)
	if in.Count {
		q.Set("count", "true")
	}
	path := appPath(appID) + "/users"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var out UserList
	if err := s.c.call(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	if out.Data == nil {
		out.Data = []User{}
	}
	return &out, nil
}

// SetLabels replaces a user's labels (PUT /v1/applications/{appId}/users/{userId}/labels,
// scope labels:write) and returns them as stored; the next session token carries them. Users
// cannot choose labels themselves: to let them pick one, show the choices in your app and call
// SetLabels from your backend.
func (s UsersService) SetLabels(ctx context.Context, appID, userID string, labels Labels) (Labels, error) {
	if labels == nil {
		labels = Labels{}
	}
	var out Labels
	if err := s.c.call(ctx, http.MethodPut, appPath(appID)+"/users/"+url.PathEscape(userID)+"/labels", labels, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Get fetches one user by id.
func (s UsersService) Get(ctx context.Context, appID, userID string) (*User, error) {
	var out User
	if err := s.c.call(ctx, http.MethodGet, fmt.Sprintf("/applications/%s/users/%s", url.PathEscape(appID), url.PathEscape(userID)), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UserBatch is the result of UsersService.Batch.
type UserBatch struct {
	Data []User `json:"data"`
	// NotFound lists the ids that belong to no user of the application.
	NotFound []string `json:"not_found"`
	// RegionsUnavailable lists the regions that could not be asked; Partial is true then.
	RegionsUnavailable []string `json:"regions_unavailable"`
	Partial            bool     `json:"partial"`
}

// Batch fetches up to 100 users by id in one call, across regions.
func (s UsersService) Batch(ctx context.Context, appID string, ids []string) (*UserBatch, error) {
	if ids == nil {
		ids = []string{}
	}
	var out UserBatch
	if err := s.c.call(ctx, http.MethodPost, appPath(appID)+"/users/batch", map[string]any{"ids": ids}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListPasskeys lists a user's passkeys.
func (s UsersService) ListPasskeys(ctx context.Context, appID, userID string) ([]Passkey, error) {
	var out struct {
		Data []Passkey `json:"data"`
	}
	if err := s.c.call(ctx, http.MethodGet, appPath(appID)+"/users/"+url.PathEscape(userID)+"/passkeys", nil, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

// DeletePasskey removes one passkey of a user.
func (s UsersService) DeletePasskey(ctx context.Context, appID, userID, passkeyID string) error {
	return s.c.call(ctx, http.MethodDelete, appPath(appID)+"/users/"+url.PathEscape(userID)+"/passkeys/"+url.PathEscape(passkeyID), nil, nil)
}

func appPath(appID string) string {
	return "/applications/" + url.PathEscape(appID)
}

// InvitationsService is FoxLoginServer.Invitations: invitations for people to become users of an
// application.
type InvitationsService struct{ c *FoxLoginServer }

// CreateInvitationInput is the payload for InvitationsService.Create. Only Email and Country
// are required.
type CreateInvitationInput struct {
	Email   string
	Country string
	Name    string
	Profile map[string]any
	Labels  Labels
	// RedirectURL is the page of yours the invitation link opens; it gets the "fit_…" token.
	RedirectURL   string
	ExpiresInDays int
	InviterName   string
}

// Create invites one person; Fox Login emails the link.
func (s InvitationsService) Create(ctx context.Context, appID string, in CreateInvitationInput) (*UserInvitation, error) {
	body := map[string]any{"email": in.Email, "country": in.Country}
	core.SetIf(body, "name", in.Name)
	if in.Profile != nil {
		body["profile"] = in.Profile
	}
	if in.Labels != nil {
		body["labels"] = in.Labels
	}
	core.SetIf(body, "redirect_url", in.RedirectURL)
	if in.ExpiresInDays > 0 {
		body["expires_in_days"] = in.ExpiresInDays
	}
	core.SetIf(body, "inviter_name", in.InviterName)
	var out UserInvitation
	if err := s.c.call(ctx, http.MethodPost, appPath(appID)+"/invitations", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// BulkInvitationsInput is the payload for InvitationsService.Bulk.
type BulkInvitationsInput struct {
	Emails        []string
	Country       string
	Labels        Labels // each value: Label("a") or LabelList("a", "b")
	RedirectURL   string
	ExpiresInDays int
	InviterName   string
}

// BulkInvitationItem is the outcome for one address of a bulk invitation.
type BulkInvitationItem struct {
	Email      string          `json:"email"`
	Status     string          `json:"status"` // "created" or "failed"
	Invitation *UserInvitation `json:"invitation,omitempty"`
	Error      *struct {
		Code    string         `json:"code"`
		Message string         `json:"message"`
		Details map[string]any `json:"details,omitempty"`
	} `json:"error,omitempty"`
}

// BulkInvitationsResult is the result of InvitationsService.Bulk.
type BulkInvitationsResult struct {
	Data    []BulkInvitationItem `json:"data"`
	Created int                  `json:"created"`
	Failed  int                  `json:"failed"`
}

// Bulk invites many addresses with the same settings. One address failing does not fail the
// call: see each item's Status.
func (s InvitationsService) Bulk(ctx context.Context, appID string, in BulkInvitationsInput) (*BulkInvitationsResult, error) {
	emails := in.Emails
	if emails == nil {
		emails = []string{}
	}
	body := map[string]any{"emails": emails, "country": in.Country}
	if in.Labels != nil {
		body["labels"] = in.Labels
	}
	core.SetIf(body, "redirect_url", in.RedirectURL)
	if in.ExpiresInDays > 0 {
		body["expires_in_days"] = in.ExpiresInDays
	}
	core.SetIf(body, "inviter_name", in.InviterName)
	var out BulkInvitationsResult
	if err := s.c.call(ctx, http.MethodPost, appPath(appID)+"/invitations/bulk", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListInvitationsInput filters InvitationsService.List. All fields are optional.
type ListInvitationsInput struct {
	Status string // "pending", "accepted", "revoked" or "expired"
	Email  string
	Limit  int
	Cursor string
}

// InvitationList is one page of invitations.
type InvitationList struct {
	Data               []UserInvitation `json:"data"`
	NextCursor         *string          `json:"next_cursor"`
	Partial            bool             `json:"partial"`
	RegionsUnavailable []string         `json:"regions_unavailable"`
	Counts             map[string]int   `json:"counts"` // pending, accepted, revoked, expired
}

// List lists the application's invitations, newest first.
func (s InvitationsService) List(ctx context.Context, appID string, in ListInvitationsInput) (*InvitationList, error) {
	q := url.Values{}
	if in.Status != "" {
		q.Set("status", in.Status)
	}
	if in.Email != "" {
		q.Set("email", in.Email)
	}
	if in.Limit > 0 {
		q.Set("limit", fmt.Sprint(in.Limit))
	}
	if in.Cursor != "" {
		q.Set("cursor", in.Cursor)
	}
	path := appPath(appID) + "/invitations"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var out InvitationList
	if err := s.c.call(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (s InvitationsService) one(ctx context.Context, method, appID, invitationID, suffix string) (*UserInvitation, error) {
	var out UserInvitation
	if err := s.c.call(ctx, method, appPath(appID)+"/invitations/"+url.PathEscape(invitationID)+suffix, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Get fetches one invitation.
func (s InvitationsService) Get(ctx context.Context, appID, invitationID string) (*UserInvitation, error) {
	return s.one(ctx, http.MethodGet, appID, invitationID, "")
}

// Revoke makes a pending invitation unusable.
func (s InvitationsService) Revoke(ctx context.Context, appID, invitationID string) (*UserInvitation, error) {
	return s.one(ctx, http.MethodPost, appID, invitationID, "/revoke")
}

// Resend emails a pending invitation again.
func (s InvitationsService) Resend(ctx context.Context, appID, invitationID string) (*UserInvitation, error) {
	return s.one(ctx, http.MethodPost, appID, invitationID, "/resend")
}

// ProvidersService is FoxLoginServer.Providers: the social login providers of an application
// ("google", "microsoft", "github", "apple").
type ProvidersService struct{ c *FoxLoginServer }

// List lists the providers and their state.
func (s ProvidersService) List(ctx context.Context, appID string) ([]Provider, error) {
	var out struct {
		Data []Provider `json:"data"`
	}
	if err := s.c.call(ctx, http.MethodGet, appPath(appID)+"/providers", nil, &out); err != nil {
		return nil, err
	}
	return out.Data, nil
}

// Get fetches one provider.
func (s ProvidersService) Get(ctx context.Context, appID, provider string) (*Provider, error) {
	var out Provider
	if err := s.c.call(ctx, http.MethodGet, appPath(appID)+"/providers/"+url.PathEscape(provider), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ProviderCredentials are the credentials of your own app at a provider (Mode "custom").
// They are write-only: the API never returns secrets. Apple uses ServicesID, TeamID, KeyID and
// PrivateKey; the others ClientID and ClientSecret. Empty fields are not sent.
type ProviderCredentials struct {
	ClientID     string
	ClientSecret string
	ServicesID   string
	TeamID       string
	KeyID        string
	PrivateKey   string
}

// UpdateProviderInput is the payload for ProvidersService.Update. Nil / empty fields are left
// as they are.
type UpdateProviderInput struct {
	Enabled     *bool
	Mode        string // "platform" (Fox Login's own app) or "custom" (yours, with Credentials)
	Credentials *ProviderCredentials
}

// Update turns a provider on or off and sets its mode and credentials.
func (s ProvidersService) Update(ctx context.Context, appID, provider string, in UpdateProviderInput) (*Provider, error) {
	body := map[string]any{}
	if in.Enabled != nil {
		body["enabled"] = *in.Enabled
	}
	core.SetIf(body, "mode", in.Mode)
	if c := in.Credentials; c != nil {
		creds := map[string]any{}
		core.SetIf(creds, "client_id", c.ClientID)
		core.SetIf(creds, "client_secret", c.ClientSecret)
		core.SetIf(creds, "services_id", c.ServicesID)
		core.SetIf(creds, "team_id", c.TeamID)
		core.SetIf(creds, "key_id", c.KeyID)
		core.SetIf(creds, "private_key", c.PrivateKey)
		body["credentials"] = creds
	}
	var out Provider
	if err := s.c.call(ctx, http.MethodPut, appPath(appID)+"/providers/"+url.PathEscape(provider), body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
