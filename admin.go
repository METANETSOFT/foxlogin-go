package foxlogin

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// AdminManagementBaseURL is the default host for the management API.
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
	// BaseURL overrides the management API host. Used for tests and self-hosting.
	BaseURL string
	// HTTPClient is the HTTP client used for requests. Defaults to http.DefaultClient.
	HTTPClient *http.Client
}

// AdminClient is the management API client: applications and users, authenticated with a
// secret key ("sk_live_...", one application) or an organization API key ("fk_live_...", all
// applications). Use it only on the server.
type AdminClient struct {
	base       string
	key        string
	httpClient *http.Client

	Applications ApplicationsService
	Users        UsersService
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

	base := opts.BaseURL
	if base == "" {
		base = AdminManagementBaseURL
	}
	base = strings.TrimRight(base, "/")

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	c := &AdminClient{base: base, key: key, httpClient: httpClient}
	c.Applications = ApplicationsService{c: c}
	c.Users = UsersService{c: c}
	return c, nil
}

func (c *AdminClient) call(ctx context.Context, method, path string, body, out any) error {
	return doRequest(ctx, c.httpClient, method, c.base+"/v1"+path, map[string]string{
		"Authorization": "Bearer " + c.key,
	}, body, out)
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
}

// Create creates a new application.
func (s ApplicationsService) Create(ctx context.Context, in CreateApplicationInput) (*Application, error) {
	userCountries := in.UserCountries
	if userCountries == nil {
		userCountries = []string{}
	}
	var out Application
	if err := s.c.call(ctx, http.MethodPost, "/applications", map[string]any{
		"name":                in.Name,
		"region":              in.Region,
		"sector":              nullableString(in.Sector),
		"user_countries":      userCountries,
		"country_restriction": in.CountryRestriction,
	}, &out); err != nil {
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

// UsersService is AdminClient.Users.
type UsersService struct{ c *AdminClient }

// CreateUserInput is the payload for UsersService.Create.
type CreateUserInput struct {
	Email         string
	Country       string
	Name          string // optional
	Labels        map[string]string
	Password      string // optional
	EmailVerified bool
}

// Create creates a user directly (no verification email). On a duplicate email it returns an
// *Error with Code "email_exists" and Details["user_id"] set to the existing user's id.
func (s UsersService) Create(ctx context.Context, appID string, in CreateUserInput) (*User, error) {
	labels := in.Labels
	if labels == nil {
		labels = map[string]string{}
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
