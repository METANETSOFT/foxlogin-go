package foxlogin

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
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

// CountryRestriction limits which countries may sign up to an application.
type CountryRestriction struct {
	Mode      string   `json:"mode"` // "all" or "only_listed"
	Countries []string `json:"countries"`
}

// AdminOptions configures an AdminClient.
type AdminOptions struct {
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
	// ClientOptions.AllowedHosts).
	AllowedHosts []string
	// HTTPClient is the HTTP client used for requests. Defaults to http.DefaultClient.
	HTTPClient *http.Client
}

// AdminClient is the management API client: applications and users, authenticated with a
// secret key ("sk_live_...", one application) or an organization API key ("fk_live_...", all
// applications). Use it only on the server.
type AdminClient struct {
	// base is BaseURL; "" means the discovery document's management_api.
	base       string
	discovery  *discovery
	key        string
	httpClient *http.Client

	Applications ApplicationsService
	Users        UsersService
	Invitations  InvitationsService
	Providers    ProvidersService
	Tokens       TokensService
	Organization OrganizationService
}

// NewAdminClient creates the management API client. It returns an *Error with code
// "invalid_api_key" if the key starts with neither "sk_" nor "fk_".
func NewAdminClient(opts AdminOptions) (*AdminClient, error) {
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
		env = EnvBaseURL()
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

	c := &AdminClient{
		base:       base,
		key:        key,
		httpClient: httpClient,
		discovery:  newDiscovery(discoveryBase, newHostPolicy([]string{opts.BaseURL, opts.DiscoveryURL, env}, opts.AllowedHosts), nil),
	}
	c.Applications = ApplicationsService{c: c}
	c.Users = UsersService{c: c}
	c.Invitations = InvitationsService{c: c}
	c.Providers = ProvidersService{c: c}
	c.Tokens = TokensService{c: c}
	c.Organization = OrganizationService{c: c}
	return c, nil
}

// call performs a typed method's call: path is its built-in path under /v1; the operation's
// method, path and host come from the discovery document.
func (c *AdminClient) call(ctx context.Context, method, path string, body, out any) error {
	doc := c.discovery.get(ctx, c.httpClient)
	m, p := resolve(doc, method, "/v1"+path)
	return doRequest(ctx, c.httpClient, m, c.host(doc)+p, map[string]string{
		"Authorization": "Bearer " + c.key,
	}, body, out)
}

func (c *AdminClient) host(doc DiscoveryDocument) string {
	if c.base != "" {
		return c.base
	}
	return doc.ManagementAPI
}

// GetDiscovery returns the discovery document in use (see Client.GetDiscovery).
func (c *AdminClient) GetDiscovery(ctx context.Context) DiscoveryDocument {
	return c.discovery.get(ctx, c.httpClient)
}

// Request sends any Management API operation of the discovery document by its name
// (operationId in the API reference), also one newer than this package, with the key as
// Bearer, and decodes the answer into out (which may be nil):
//
//	err := admin.Request(ctx, "users.sessions.revoke_all", foxlogin.RequestOptions{
//		Params: map[string]string{"app_id": "app_…", "user_id": "usr_…"},
//	}, nil)
//
// {name} placeholders of the path come from opts.Params (URL-encoded). An end-user operation
// fails with wrong_server.
func (c *AdminClient) Request(ctx context.Context, operation string, opts RequestOptions, out any) error {
	doc := c.discovery.get(ctx, c.httpClient)
	op, err := operationOf(doc, operation)
	if err != nil {
		return err
	}
	if op.Server != "management" {
		return &Error{Status: 0, Code: "wrong_server", Message: fmt.Sprintf("%q is not a Management API operation (server %q).", operation, op.Server), Details: map[string]any{"server": op.Server}}
	}
	path, err := fillPath(op, opts.Params, opts.Query)
	if err != nil {
		return err
	}
	return doRequest(ctx, c.httpClient, op.Method, c.host(doc)+path, map[string]string{
		"Authorization": "Bearer " + c.key,
	}, opts.Body, out)
}

// ApplicationsService is AdminClient.Applications.
type ApplicationsService struct{ c *AdminClient }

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
		"sector":              nullableString(in.Sector),
		"user_countries":      userCountries,
		"country_restriction": in.CountryRestriction,
	}
	setIf(body, "token_alg", in.TokenAlg)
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

// UpdateApplicationSignIn is the sign-in part of UpdateApplicationInput. Nil fields are left
// as they are.
type UpdateApplicationSignIn struct {
	// Username lets password sign-in take the username (since contract 0.11). Turning it on
	// needs the "username" user field on: 400 username_field_off otherwise.
	Username *bool
}

// UpdateApplicationInput is the payload for ApplicationsService.Update. Empty / nil fields are
// not sent and are left as they are.
type UpdateApplicationInput struct {
	Name   string
	SignIn *UpdateApplicationSignIn
}

// Update changes an application's settings (PATCH /v1/applications/{appId}).
func (s ApplicationsService) Update(ctx context.Context, appID string, in UpdateApplicationInput) (*Application, error) {
	body := map[string]any{}
	setIf(body, "name", in.Name)
	if in.SignIn != nil {
		signIn := map[string]any{}
		if in.SignIn.Username != nil {
			signIn["username"] = *in.SignIn.Username
		}
		body["sign_in"] = signIn
	}
	var out Application
	if err := s.c.call(ctx, http.MethodPatch, appPath(appID), body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// TokensService is AdminClient.Tokens.
type TokensService struct{ c *AdminClient }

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

// OrganizationService is AdminClient.Organization: calls about the organization of an
// organization API key ("fk_live_...").
type OrganizationService struct{ c *AdminClient }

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

// UsersService is AdminClient.Users.
type UsersService struct{ c *AdminClient }

// CreateUserInput is the payload for UsersService.Create.
type CreateUserInput struct {
	Email         string
	Country       string
	Name          string // optional
	Labels        Labels // each value: Label("a") or LabelList("a", "b")
	Password      string // optional
	EmailVerified bool
}

// Create creates a user directly (no verification email). On a duplicate email it returns an
// *Error with Code "email_exists" and Details["user_id"] set to the existing user's id.
func (s UsersService) Create(ctx context.Context, appID string, in CreateUserInput) (*User, error) {
	labels := in.Labels
	if labels == nil {
		labels = Labels{}
	}
	var out User
	err := s.c.call(ctx, http.MethodPost, fmt.Sprintf("/applications/%s/users", url.PathEscape(appID)), map[string]any{
		"email":          in.Email,
		"country":        in.Country,
		"name":           nullableString(in.Name),
		"labels":         labels,
		"password":       nullableString(in.Password),
		"email_verified": in.EmailVerified,
	}, &out)
	if err != nil {
		return nil, err
	}
	return &out, nil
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

// setIf adds key to body when the value is not the zero value. The invitation endpoints
// refuse unknown and null fields, so only what was given is sent.
func setIf(body map[string]any, key, value string) {
	if value != "" {
		body[key] = value
	}
}

// InvitationsService is AdminClient.Invitations: invitations for people to become users of an
// application.
type InvitationsService struct{ c *AdminClient }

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
	setIf(body, "name", in.Name)
	if in.Profile != nil {
		body["profile"] = in.Profile
	}
	if in.Labels != nil {
		body["labels"] = in.Labels
	}
	setIf(body, "redirect_url", in.RedirectURL)
	if in.ExpiresInDays > 0 {
		body["expires_in_days"] = in.ExpiresInDays
	}
	setIf(body, "inviter_name", in.InviterName)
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
	setIf(body, "redirect_url", in.RedirectURL)
	if in.ExpiresInDays > 0 {
		body["expires_in_days"] = in.ExpiresInDays
	}
	setIf(body, "inviter_name", in.InviterName)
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

// ProvidersService is AdminClient.Providers: the social login providers of an application
// ("google", "microsoft", "github", "apple").
type ProvidersService struct{ c *AdminClient }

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
	setIf(body, "mode", in.Mode)
	if c := in.Credentials; c != nil {
		creds := map[string]any{}
		setIf(creds, "client_id", c.ClientID)
		setIf(creds, "client_secret", c.ClientSecret)
		setIf(creds, "services_id", c.ServicesID)
		setIf(creds, "team_id", c.TeamID)
		setIf(creds, "key_id", c.KeyID)
		setIf(creds, "private_key", c.PrivateKey)
		body["credentials"] = creds
	}
	var out Provider
	if err := s.c.call(ctx, http.MethodPut, appPath(appID)+"/providers/"+url.PathEscape(provider), body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
