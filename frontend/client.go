package frontend

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/METANETSOFT/foxlogin-go/internal/core"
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

// AuthState describes whether the client is signed in, and as whom. It is passed to every
// listener registered with OnChange.
type AuthState struct {
	SignedIn bool
	User     *User
}

// Options configures a FoxLoginFrontend.
type Options struct {
	// PublishableKey is the "pk_live_<region>_..." key from the dashboard. The region is read
	// from it; the developer never passes a region directly.
	PublishableKey string
	// BaseURL overrides the entry region host derived from PublishableKey (the region of the
	// key). Used for tests and self-hosting. Calls that do not depend on a user's region
	// (GetAppConfig, CheckAvailability, locating an address) go there.
	BaseURL string
	// RegionHosts overrides the host of a region, e.g.
	// map[string]string{"EU": "http://localhost:8081", "TR": "http://localhost:8082"}. Keys are
	// upper-cased and trailing slashes removed. Overrides win over every host Fox Login answers
	// with. Used for tests and self-hosting.
	RegionHosts map[string]string
	// DiscoveryURL is where the discovery document is read from (a host, or the full URL of
	// the document). Default: BaseURL, else the FOXLOGIN_BASE_URL environment variable (the
	// deployment root, e.g. https://api-staging.foxlogin.app), else the publishable key's
	// region host. Its host is trusted like BaseURL's.
	DiscoveryURL string
	// AllowedHosts lets the discovery document name hosts outside foxlogin.app: a host name
	// ("auth.example.com", https only) or an origin ("http://localhost:8081"). http is
	// accepted only for localhost, 127.0.0.1 and ::1.
	AllowedHosts []string
	// Storage is where the session is persisted. Defaults to NewMemoryStorage().
	Storage SessionStorage
	// HTTPClient is the HTTP client used for requests. Defaults to http.DefaultClient.
	HTTPClient *http.Client
}

type storedSession struct {
	// Host is a host a region named for this account with 409 wrong_region (HostRegion is set
	// then). Without HostRegion it is the host the sign-in went to, kept by older versions and
	// not used: calls after sign-in go to the host of the account's region.
	Host         string    `json:"host,omitempty"`
	HostRegion   string    `json:"host_region,omitempty"`
	User         User      `json:"user"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	// SessionID is the id of the server session (for the hosted sign-out page). Empty in
	// sessions stored by an SDK older than 0.10.
	SessionID string `json:"session_id,omitempty"`
}

// FoxLoginFrontend is the core end-user client of the Fox Login SDK, authenticated with a
// publishable key: configuration, sign-up (in one call and in steps), sign-in with a password
// or an emailed code, password reset, the second sign-in step with a code (VerifyMfa), tokens
// and refresh, the profile, sign-out, locating a user's region and the discovery document.
// Social sign-in, magic links, passkeys, 2FA setup, SMS sign-in, the hosted pages and
// invitations are in the packages under frontend/, as functions that take this client.
// Create one per application.
type FoxLoginFrontend struct {
	baseURL string
	// entryRegion is the region of the publishable key, upper-cased ("EU" for pk_live_eu_…).
	entryRegion string
	key         string
	storage     SessionStorage
	httpClient  *http.Client
	storageKey  string

	mu       sync.Mutex
	session  *storedSession
	loaded   bool
	inflight *inflightRefresh

	hostOverrides map[string]string
	discovery     *core.Discovery

	routeMu sync.Mutex
	config  *AppConfig
	// emailHosts maps a lower-cased email to the host of its region (from sign-up or locate),
	// so codes are checked where they were sent.
	emailHosts map[string]string
	mfaHosts   map[string]string

	listenersMu sync.Mutex
	listeners   map[int]func(AuthState)
	nextID      int
}

type inflightRefresh struct {
	done  chan struct{}
	token string
	err   error
}

// New creates the end-user client. It returns an *Error if PublishableKey does not look
// like "pk_live_<region>_...".
func New(opts Options) (*FoxLoginFrontend, error) {
	region, err := RegionFromPublishableKey(opts.PublishableKey)
	if err != nil {
		return nil, err
	}

	baseURL := opts.BaseURL
	if baseURL == "" {
		baseURL = fmt.Sprintf("https://%s.auth.foxlogin.app", region)
	}
	baseURL = strings.TrimRight(baseURL, "/")

	overrides := map[string]string{}
	if opts.BaseURL != "" {
		overrides[strings.ToUpper(region)] = baseURL
	}
	for k, v := range opts.RegionHosts {
		overrides[strings.ToUpper(k)] = strings.TrimRight(v, "/")
	}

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

	// FOXLOGIN_BASE_URL names the deployment root, where the document is read; region hosts
	// then come from the document (it is not the entry host). Explicit options win.
	env := ""
	if opts.BaseURL == "" && opts.DiscoveryURL == "" {
		env = core.EnvBaseURL()
	}
	discoveryBase := opts.DiscoveryURL
	if discoveryBase == "" {
		discoveryBase = env
	}
	if discoveryBase == "" {
		discoveryBase = baseURL
	}

	return &FoxLoginFrontend{
		discovery:   core.NewDiscovery(discoveryBase, core.NewHostPolicy([]string{opts.BaseURL, opts.DiscoveryURL, env}, opts.AllowedHosts), storage),
		baseURL:     baseURL,
		entryRegion: strings.ToUpper(region),
		key:         key,
		storage:     storage,
		httpClient:  httpClient,
		storageKey:  storageKey,
		listeners:   map[int]func(AuthState){},

		hostOverrides: overrides,
		emailHosts:    map[string]string{},
		mfaHosts:      map[string]string{},
	}, nil
}

// BaseURL is the entry region host (the region of the publishable key, or
// Options.BaseURL). Calls for a particular user go to that user's region instead.
func (c *FoxLoginFrontend) BaseURL() string {
	return c.baseURL
}

// State returns the current auth state without making a network call.
func (c *FoxLoginFrontend) State() AuthState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stateLocked()
}

func (c *FoxLoginFrontend) stateLocked() AuthState {
	if c.session == nil {
		return AuthState{SignedIn: false}
	}
	u := c.session.User
	return AuthState{SignedIn: true, User: &u}
}

// OnChange registers a listener invoked on sign-in, sign-up verification, refresh and sign-out.
// It returns a function that unsubscribes the listener.
func (c *FoxLoginFrontend) OnChange(fn func(AuthState)) func() {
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

func (c *FoxLoginFrontend) emit(state AuthState) {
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

func (c *FoxLoginFrontend) ensureLoaded(ctx context.Context) error {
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

// save stores the session. An empty host keeps the host of the current session.
func (c *FoxLoginFrontend) save(ctx context.Context, user User, t TokenPair, host string) error {
	sessionID := t.SessionID
	hostRegion := ""
	c.mu.Lock()
	if c.session != nil {
		// A new sign-in (host given) drops a host learned from wrong_region.
		if host == "" {
			host = c.session.Host
			hostRegion = c.session.HostRegion
		}
		if sessionID == "" {
			sessionID = c.session.SessionID
		}
	}
	c.mu.Unlock()
	s := &storedSession{
		Host:         host,
		HostRegion:   hostRegion,
		User:         user,
		AccessToken:  t.AccessToken,
		RefreshToken: t.RefreshToken,
		ExpiresAt:    time.Now().Add(time.Duration(t.ExpiresIn) * time.Second),
		SessionID:    sessionID,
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

func (c *FoxLoginFrontend) clear(ctx context.Context) error {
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

func (c *FoxLoginFrontend) post(ctx context.Context, path string, body, out any) error {
	return c.postTo(ctx, c.entryHost(ctx), path, body, out)
}

func (c *FoxLoginFrontend) postTo(ctx context.Context, host, path string, body, out any) error {
	return c.send(ctx, http.MethodPost, host, path, map[string]string{
		"X-Fox-Publishable-Key": c.key,
	}, body, out)
}

// send performs a call of a typed method: path is its built-in path; the operation's method
// and path come from the discovery document.
func (c *FoxLoginFrontend) send(ctx context.Context, method, host, path string, headers map[string]string, body, out any) error {
	m, p := core.Resolve(c.discovery.Get(ctx, c.httpClient), method, path)
	return core.DoRequest(ctx, c.httpClient, m, host+p, headers, body, out)
}

// entryHost is the host of the publishable key's region (or BaseURL).
func (c *FoxLoginFrontend) entryHost(ctx context.Context) string {
	return c.hostOf(ctx, c.entryRegion)
}

// entryHostNow is entryHost without waiting for the discovery document (URL builders).
func (c *FoxLoginFrontend) entryHostNow() string {
	if h, ok := c.hostOverrides[c.entryRegion]; ok {
		return h
	}
	if r, ok := c.discovery.Current().Regions[c.entryRegion]; ok && r.Host != "" {
		return r.Host
	}
	return core.BuiltinRegionHost(c.entryRegion)
}

// GetDiscovery returns the discovery document in use: which regions exist, their hosts and
// every operation's method, path and kind of server. It is read on first use and kept for its
// max-age; the built-in hosts and paths when Fox Login could not be reached yet.
func (c *FoxLoginFrontend) GetDiscovery(ctx context.Context) DiscoveryDocument {
	return c.discovery.Get(ctx, c.httpClient)
}

// Request sends any end-user operation of the discovery document by its name (operationId in
// the API reference), also one newer than this package, and decodes the answer into out (which
// may be nil). It goes to opts.Region's host, else the signed-in account's region (with its
// access token as Bearer, following one 409 wrong_region), else the publishable key's region.
// A Management API operation fails with wrong_server; use server.FoxLoginServer.Request.
func (c *FoxLoginFrontend) Request(ctx context.Context, operation string, opts RequestOptions, out any) error {
	doc := c.discovery.Get(ctx, c.httpClient)
	op, err := core.OperationOf(doc, operation)
	if err != nil {
		return err
	}
	if op.Server != "region" {
		return &Error{Status: 0, Code: "wrong_server", Message: fmt.Sprintf("%q is not an end-user API operation (server %q).", operation, op.Server), Details: map[string]any{"server": op.Server}}
	}
	path, err := core.FillPath(op, opts.Params, opts.Query)
	if err != nil {
		return err
	}
	headers := map[string]string{"X-Fox-Publishable-Key": c.key}
	if opts.Region != "" {
		return core.DoRequest(ctx, c.httpClient, op.Method, c.hostOf(ctx, opts.Region)+path, headers, opts.Body, out)
	}
	token, err := c.GetToken(ctx)
	if err != nil {
		return err
	}
	if token == "" {
		return core.DoRequest(ctx, c.httpClient, op.Method, c.entryHost(ctx)+path, headers, opts.Body, out)
	}
	headers["Authorization"] = "Bearer " + token
	return c.accountCall(ctx, op.Method, path, headers, opts.Body, out, false)
}

// OperationURL returns the URL of an operation the browser opens ("hosted" operations such as
// hosted.sign_in or oauth.start): at opts.Region's host, else the signed-in account's, else the
// publishable key's.
func (c *FoxLoginFrontend) OperationURL(ctx context.Context, operation string, opts RequestOptions) (string, error) {
	op, err := core.OperationOf(c.discovery.Get(ctx, c.httpClient), operation)
	if err != nil {
		return "", err
	}
	path, err := core.FillPath(op, opts.Params, opts.Query)
	if err != nil {
		return "", err
	}
	host := c.sessionHost(ctx)
	if opts.Region != "" {
		host = c.hostOf(ctx, opts.Region)
	}
	return host + path, nil
}

// GetAppConfig returns the application's public configuration: name, region, which sign-in
// methods are on, the providers, the user fields the sign-up form should show (off / optional
// / required) and the regions users are stored in. The answer is cached for the lifetime of
// the client; a failed fetch is not cached.
func (c *FoxLoginFrontend) GetAppConfig(ctx context.Context) (*AppConfig, error) {
	c.routeMu.Lock()
	cached := c.config
	c.routeMu.Unlock()
	if cached != nil {
		return cached, nil
	}
	var out AppConfig
	if err := c.send(ctx, http.MethodGet, c.entryHost(ctx), "/v1/client/app", map[string]string{
		"X-Fox-Publishable-Key": c.key,
	}, nil, &out); err != nil {
		return nil, err
	}
	c.routeMu.Lock()
	if c.config == nil {
		c.config = &out
	}
	cached = c.config
	c.routeMu.Unlock()
	return cached, nil
}

// hostOf returns the host of a region: an override (RegionHosts; BaseURL for the publishable
// key's region), the discovery document, the application's map, or
// https://<region>.auth.foxlogin.app.
func (c *FoxLoginFrontend) hostOf(ctx context.Context, region string) string {
	r := strings.ToUpper(strings.TrimSpace(region))
	if h, ok := c.hostOverrides[r]; ok {
		return h
	}
	if reg, ok := c.discovery.Get(ctx, c.httpClient).Regions[r]; ok && reg.Host != "" {
		return reg.Host
	}
	if r == c.entryRegion {
		// The application's map is read from this host: it cannot name it.
		return core.BuiltinRegionHost(r)
	}
	if cfg, err := c.GetAppConfig(ctx); err == nil && cfg.Regions != nil {
		if h := cfg.Regions.Hosts[r]; h != "" {
			return strings.TrimRight(h, "/")
		}
	}
	return core.BuiltinRegionHost(r)
}

// RegionForCountry returns the region a country's users are stored in ("EU", "TR", ...), from
// the application's map (see AppConfig.Regions). When the map is not available: TR for
// Türkiye, EU for every other country.
func (c *FoxLoginFrontend) RegionForCountry(ctx context.Context, country string) string {
	cc := strings.ToUpper(strings.TrimSpace(country))
	if cfg, err := c.GetAppConfig(ctx); err == nil && cfg.Regions != nil {
		if r := cfg.Regions.Countries[cc]; r != "" {
			return r
		}
		if cfg.Regions.Default != "" {
			return cfg.Regions.Default
		}
	}
	if cc == "TR" {
		return "TR"
	}
	return "EU"
}

// hostForEmail returns the region host where this address signs in. It asks Fox Login
// (POST /v1/client/locate) once per address and caches the answer; the host remembered from
// SignUp wins. Fox Login answers without telling whether the address has an account. When
// locate fails (other than rate_limited or invalid_publishable_key) it falls back to the entry
// host without caching (older single-region servers).
func (c *FoxLoginFrontend) hostForEmail(ctx context.Context, email string) (string, error) {
	return c.locate(ctx, strings.ToLower(strings.TrimSpace(email)), map[string]any{"email": email})
}

// hostForPhone returns the region host of the user with this phone number (SMS sign-in), like
// hostForEmail: POST /v1/client/locate {"phone"} once per number, cached.
func (c *FoxLoginFrontend) hostForPhone(ctx context.Context, phone string) (string, error) {
	k := strings.TrimSpace(phone)
	if n, ok := core.NormalizePhone(phone); ok {
		k = n
	}
	return c.locate(ctx, "phone:"+k, map[string]any{"phone": phone})
}

// hostForUsername returns the region host of the user with this username, like hostForEmail:
// POST /v1/client/locate {"username"} once per username (case ignored), cached. Servers before
// contract 0.11 do not locate usernames: the entry host then.
func (c *FoxLoginFrontend) hostForUsername(ctx context.Context, username string) (string, error) {
	u := strings.TrimSpace(username)
	return c.locate(ctx, "username:"+strings.ToLower(u), map[string]any{"username": u})
}

// hostForIdentifier returns the host for a sign-in identifier: one with "@" is located as an
// email; anything else as a username when the application's sign_in.username is on, else the
// entry host.
func (c *FoxLoginFrontend) hostForIdentifier(ctx context.Context, identifier string) (string, error) {
	if strings.Contains(identifier, "@") {
		return c.hostForEmail(ctx, identifier)
	}
	if cfg, err := c.GetAppConfig(ctx); err == nil && cfg.SignIn.Username {
		return c.hostForUsername(ctx, identifier)
	}
	return c.entryHost(ctx), nil
}

// Locate returns the region of a user and its host, by exactly one of email, phone or username
// (POST /v1/client/locate). Fox Login answers without telling whether the user exists.
func (c *FoxLoginFrontend) Locate(ctx context.Context, in LocateInput) (*LocateResult, error) {
	body := map[string]any{}
	core.SetIf(body, "email", in.Email)
	core.SetIf(body, "phone", in.Phone)
	core.SetIf(body, "username", strings.TrimSpace(in.Username))
	if len(body) != 1 {
		return nil, &Error{Status: 0, Code: "invalid_request", Message: "Give exactly one of Email, Phone or Username."}
	}
	var out LocateResult
	if err := c.post(ctx, "/v1/client/locate", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// LocateInput is the payload for Locate: set exactly one field.
type LocateInput struct {
	Email    string
	Phone    string
	Username string // since contract 0.11
}

// LocateResult is the region of a user and the host of that region.
type LocateResult struct {
	Region string `json:"region"`
	Host   string `json:"host"`
}

func (c *FoxLoginFrontend) locate(ctx context.Context, k string, body map[string]any) (string, error) {
	c.routeMu.Lock()
	known := c.emailHosts[k]
	c.routeMu.Unlock()
	if known != "" {
		return known, nil
	}
	var r struct {
		Region string `json:"region"`
		Host   string `json:"host"`
	}
	if err := c.post(ctx, "/v1/client/locate", body, &r); err != nil {
		var fe *Error
		if errors.As(err, &fe) && (fe.Code == "rate_limited" || fe.Code == "invalid_publishable_key") {
			return "", err
		}
		return c.entryHost(ctx), nil
	}
	host, ok := c.hostOverrides[strings.ToUpper(r.Region)]
	if !ok {
		host = strings.TrimRight(r.Host, "/")
	}
	if host == "" {
		return c.entryHost(ctx), nil
	}
	c.routeMu.Lock()
	c.emailHosts[k] = host
	c.routeMu.Unlock()
	return host, nil
}

// sessionHost returns the host of the region the signed-in account lives in: every call after
// sign-in (refresh, sign-out, profile, password, sessions, MFA, step-up, passkeys, SMS) goes
// there, whichever host the sign-in went to. The entry host when signed out.
func (c *FoxLoginFrontend) sessionHost(ctx context.Context) string {
	_ = c.ensureLoaded(ctx)
	c.mu.Lock()
	s := c.session
	c.mu.Unlock()
	if s == nil {
		return c.entryHost(ctx)
	}
	if s.Host != "" && s.HostRegion != "" {
		return s.Host
	}
	region := accountRegion(s)
	if region == "" {
		if s.Host != "" {
			return s.Host
		}
		return c.entryHost(ctx)
	}
	return c.hostOf(ctx, region)
}

// AccountHost returns the host of the region the signed-in user's account lives in (the entry
// host when signed out), for the application's own calls to the end-user API with GetToken.
func (c *FoxLoginFrontend) AccountHost(ctx context.Context) string {
	return c.sessionHost(ctx)
}

var userRegion = regexp.MustCompile(`^usr_([a-z]{2})_`)

// accountRegion returns the region the signed-in account lives in: the user's region, else
// the rgn claim of the access token, else the region in the user id ("usr_tr_…"). "" when none
// names one.
func accountRegion(s *storedSession) string {
	if r := strings.TrimSpace(s.User.Region); r != "" {
		return strings.ToUpper(r)
	}
	if r := rgnOfToken(s.AccessToken); r != "" {
		return r
	}
	if m := userRegion.FindStringSubmatch(s.User.ID); m != nil {
		return strings.ToUpper(m[1])
	}
	return ""
}

// rgnOfToken returns the rgn claim of a JWT (read, not verified), or "".
func rgnOfToken(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return ""
	}
	var claims struct {
		Rgn string `json:"rgn"`
	}
	if json.Unmarshal(raw, &claims) != nil {
		return ""
	}
	return strings.ToUpper(strings.TrimSpace(claims.Rgn))
}

// atAccountHost performs a call after sign-in at the account's host. It follows one
// 409 wrong_region and remembers the host it names.
func (c *FoxLoginFrontend) atAccountHost(ctx context.Context, method, path string, headers map[string]string, body, out any) error {
	return c.accountCall(ctx, method, path, headers, body, out, true)
}

// accountCall is atAccountHost; typed is true for a typed method's built-in path (looked up in
// the discovery document) and false for a path already taken from it (Request).
func (c *FoxLoginFrontend) accountCall(ctx context.Context, method, path string, headers map[string]string, body, out any, typed bool) error {
	do := func(host string) error {
		if typed {
			return c.send(ctx, method, host, path, headers, body, out)
		}
		return core.DoRequest(ctx, c.httpClient, method, host+path, headers, body, out)
	}
	err := do(c.sessionHost(ctx))
	next := c.wrongRegionHost(err)
	if err == nil || next == "" {
		return err
	}
	region, _ := core.DetailString(err, "region")
	region = strings.ToUpper(region)
	if region == "" {
		region = "?"
	}
	c.mu.Lock()
	var learned *storedSession
	if c.session != nil {
		ns := *c.session
		ns.Host, ns.HostRegion = next, region
		c.session = &ns
		learned = &ns
	}
	c.mu.Unlock()
	if learned != nil {
		if raw, mErr := json.Marshal(learned); mErr == nil {
			_ = c.storage.Set(ctx, c.storageKey, string(raw))
		}
	}
	return do(next)
}

// CheckAvailabilityInput is the payload for CheckAvailability.
type CheckAvailabilityInput struct {
	// Field is "username" or "phone". Email addresses can't be checked.
	Field string
	Value string
}

// Availability is the result of CheckAvailability.
type Availability struct {
	Field string `json:"field"`
	// Value is the normalised value (e.g. the phone number in E.164 form).
	Value     string `json:"value"`
	Available bool   `json:"available"`
}

// CheckAvailability reports whether a username or phone number is valid and still free in the
// application (across all regions). Use it while the user types in a sign-up or profile form.
// Email addresses can't be checked (that would reveal which addresses have accounts); a
// malformed value or another field answers invalid_field (400).
func (c *FoxLoginFrontend) CheckAvailability(ctx context.Context, in CheckAvailabilityInput) (*Availability, error) {
	var out Availability
	if err := c.post(ctx, "/v1/client/check", map[string]any{"field": in.Field, "value": in.Value}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// IPCheckResult is the result of CheckIP.
type IPCheckResult struct {
	// Country is the visitor's IP country (ISO 3166-1 alpha-2), or "" when unknown.
	Country       string `json:"country"`
	SignUpAllowed bool   `json:"sign_up_allowed"`
	SignInAllowed bool   `json:"sign_in_allowed"`
	// IPCheck reports whether the application checks the IP country.
	IPCheck bool `json:"ip_check"`
}

// CheckIP returns the visitor's IP country and whether the application lets them sign up and
// sign in from there (dashboard: Login settings › General › only listed countries + IP check).
// Use it to explain before the form; the server enforces it anyway with code
// ip_country_not_allowed (403). Called from a backend, the IP is the backend's.
func (c *FoxLoginFrontend) CheckIP(ctx context.Context) (*IPCheckResult, error) {
	var out IPCheckResult
	if err := c.send(ctx, http.MethodGet, c.entryHost(ctx), "/v1/client/ip", map[string]string{
		"X-Fox-Publishable-Key": c.key,
	}, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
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

// SignUp registers a new user. It always resolves to {Status: "verification_sent"}, including
// when the email address already has an account, so sign-up cannot be used to enumerate
// accounts.
//
// The user is stored in the region of Country (see RegionForCountry), so the request goes to
// that region's host; if the server answers 409 wrong_region it is retried once at the host it
// names. Before anything is sent, a malformed Email returns an *Error with code invalid_email
// (Status 0, Details["field"] = "email") and a non-empty Profile["phone"] string that is not
// an international number returns code invalid_field (Status 0, Details["field"] = "phone").
func (c *FoxLoginFrontend) SignUp(ctx context.Context, in SignUpInput) (*SignUpResult, error) {
	if !core.IsValidEmail(in.Email) {
		return nil, &Error{Status: 0, Code: "invalid_email", Message: "Enter a valid email address.", Details: map[string]any{"field": "email"}}
	}
	if err := core.CheckProfilePhone(in.Profile); err != nil {
		return nil, err
	}
	var out SignUpResult
	body := map[string]any{
		"email":    in.Email,
		"password": in.Password,
		"country":  in.Country,
		"name":     core.NullableString(in.Name),
	}
	if in.Profile != nil {
		body["profile"] = in.Profile
	}
	host := c.hostOf(ctx, c.RegionForCountry(ctx, in.Country))
	err := c.postTo(ctx, host, "/v1/client/sign_up", body, &out)
	if err != nil {
		var fe *Error
		wrongHost, _ := core.DetailString(err, "host")
		if !errors.As(err, &fe) || fe.Code != "wrong_region" || wrongHost == "" {
			return nil, err
		}
		region, _ := core.DetailString(err, "region")
		if h, ok := c.hostOverrides[strings.ToUpper(region)]; ok {
			host = h
		} else {
			host = strings.TrimRight(wrongHost, "/")
		}
		if err := c.postTo(ctx, host, "/v1/client/sign_up", body, &out); err != nil {
			return nil, err
		}
	}
	c.routeMu.Lock()
	c.emailHosts[strings.ToLower(strings.TrimSpace(in.Email))] = host
	c.routeMu.Unlock()
	return &out, nil
}

// VerifySignUpInput is the payload for VerifySignUp.
type VerifySignUpInput struct {
	Email string
	Code  string
}

// signInResponse mirrors the wire shape of every sign-in-shaped endpoint: either a Session, or
// {"status": "mfa_required" | "mfa_setup_required", "mfa_token": "..."}.
type signInResponse struct {
	Status   string   `json:"status"`
	MfaToken string   `json:"mfa_token"`
	Factors  []string `json:"factors"`
	User     User     `json:"user"`
	TokenPair
}

func (c *FoxLoginFrontend) completeSignIn(ctx context.Context, host, path string, body map[string]any) (*SignInResult, error) {
	var resp signInResponse
	if err := c.postTo(ctx, host, path, body, &resp); err != nil {
		return nil, err
	}
	if resp.Status == "mfa_required" || resp.Status == "mfa_setup_required" {
		c.routeMu.Lock()
		c.mfaHosts[resp.MfaToken] = host
		c.routeMu.Unlock()
		return &SignInResult{
			Status:           resp.Status,
			MFARequired:      resp.Status == "mfa_required",
			MFASetupRequired: resp.Status == "mfa_setup_required",
			MFAToken:         resp.MfaToken,
			Factors:          resp.Factors,
		}, nil
	}
	// The session belongs to the user's region (a Google sign-up may be created elsewhere).
	sessionHost := host
	if resp.User.Region != "" {
		sessionHost = c.hostOf(ctx, resp.User.Region)
	}
	if err := c.save(ctx, resp.User, resp.TokenPair, sessionHost); err != nil {
		return nil, err
	}
	user := resp.User
	return &SignInResult{Status: "signed_in", User: &user}, nil
}

// VerifySignUp confirms the verification code sent by SignUp. On success it stores the new
// session and returns the signed-in user; if the account has two-factor authentication on, it
// returns a result with MFARequired set and stores nothing.
func (c *FoxLoginFrontend) VerifySignUp(ctx context.Context, in VerifySignUpInput) (*SignInResult, error) {
	host, err := c.hostForEmail(ctx, in.Email)
	if err != nil {
		return nil, err
	}
	return c.completeSignIn(ctx, host, "/v1/client/sign_up/verify", map[string]any{
		"email": in.Email,
		"code":  in.Code,
	})
}

// SignInInput is the payload for SignIn. Set Email, or Identifier (since contract 0.11): the
// email address, or the username where the application's sign_in.username is on (see
// AppConfig.SignIn.Username). Identifier wins when both are set.
type SignInInput struct {
	Email      string
	Identifier string
	Password   string
}

// SignIn authenticates a user, stores the session and returns the signed-in user; if the
// account has two-factor authentication on, it returns a result with MFARequired set and stores
// nothing — call VerifyMfa to finish signing in. With Identifier the body is
// {identifier, password}; a wrong or unknown username answers like a wrong password
// (401 invalid_credentials).
func (c *FoxLoginFrontend) SignIn(ctx context.Context, in SignInInput) (*SignInResult, error) {
	if id := strings.TrimSpace(in.Identifier); id != "" {
		host, err := c.hostForIdentifier(ctx, id)
		if err != nil {
			return nil, err
		}
		return c.completeSignIn(ctx, host, "/v1/client/sign_in", map[string]any{
			"identifier": id,
			"password":   in.Password,
		})
	}
	host, err := c.hostForEmail(ctx, in.Email)
	if err != nil {
		return nil, err
	}
	return c.completeSignIn(ctx, host, "/v1/client/sign_in", map[string]any{
		"email":    in.Email,
		"password": in.Password,
	})
}

// VerifyMfaInput is the payload for VerifyMfa.
type VerifyMfaInput struct {
	MFAToken string
	Code     string // a 6-digit TOTP code or a recovery code
	// Factor is "sms" for the code texted by mfa.SendSignInSmsCode. Empty (the default) for a TOTP
	// or recovery code; it is sent only when set.
	Factor string
}

// VerifyMfa finishes a sign-in that returned MFARequired, posting the TOTP (or recovery) code
// along with the MFA token. On success it stores the session and returns the signed-in user.
func (c *FoxLoginFrontend) VerifyMfa(ctx context.Context, in VerifyMfaInput) (*User, error) {
	c.routeMu.Lock()
	host := c.mfaHosts[in.MFAToken]
	c.routeMu.Unlock()
	if host == "" {
		host = c.entryHost(ctx)
	}
	var s Session
	body := map[string]any{"mfa_token": in.MFAToken, "code": in.Code}
	if in.Factor != "" {
		body["factor"] = in.Factor
	}
	if err := c.postTo(ctx, host, "/v1/client/sign_in/mfa", body, &s); err != nil {
		return nil, err
	}
	c.routeMu.Lock()
	delete(c.mfaHosts, in.MFAToken)
	c.routeMu.Unlock()
	if err := c.save(ctx, s.User, s.TokenPair, host); err != nil {
		return nil, err
	}
	return &s.User, nil
}

// mfaCall is a 2FA call with the access token at the session's region or, during a sign-in,
// with mfa_token in the body at the host that issued it.
func (c *FoxLoginFrontend) mfaCall(ctx context.Context, path string, body map[string]any, mfaToken string, out any) error {
	if mfaToken != "" {
		body["mfa_token"] = mfaToken
		c.routeMu.Lock()
		host := c.mfaHosts[mfaToken]
		c.routeMu.Unlock()
		if host == "" {
			host = c.entryHost(ctx)
		}
		return c.postTo(ctx, host, path, body, out)
	}
	token, err := c.GetToken(ctx)
	if err != nil {
		return err
	}
	if token == "" {
		return &Error{Status: 401, Code: "signed_out", Message: "Sign in first."}
	}
	return c.atAccountHost(ctx, http.MethodPost, path, map[string]string{
		"X-Fox-Publishable-Key": c.key,
		"Authorization":         "Bearer " + token,
	}, body, out)
}

// takeMfaHost returns (and forgets) the host that issued an MFA token; the entry host when
// unknown.
func (c *FoxLoginFrontend) takeMfaHost(mfaToken string) string {
	c.routeMu.Lock()
	defer c.routeMu.Unlock()
	host := c.mfaHosts[mfaToken]
	delete(c.mfaHosts, mfaToken)
	if host == "" {
		host = c.entryHostNow()
	}
	return host
}

// SendSignInCodeInput is the payload for SendSignInCode.
type SendSignInCodeInput struct {
	Email string
}

// SendSignInCode emails a one-time sign-in code. It always resolves to
// {Status: "code_sent"}.
func (c *FoxLoginFrontend) SendSignInCode(ctx context.Context, in SendSignInCodeInput) (*SignUpResult, error) {
	var out SignUpResult
	host, err := c.hostForEmail(ctx, in.Email)
	if err != nil {
		return nil, err
	}
	if err := c.postTo(ctx, host, "/v1/client/sign_in/email_code", map[string]any{"email": in.Email}, &out); err != nil {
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
func (c *FoxLoginFrontend) SignInWithCode(ctx context.Context, in SignInWithCodeInput) (*SignInResult, error) {
	host, err := c.hostForEmail(ctx, in.Email)
	if err != nil {
		return nil, err
	}
	return c.completeSignIn(ctx, host, "/v1/client/sign_in/email_code/verify", map[string]any{
		"email": in.Email,
		"code":  in.Code,
	})
}

// StartPasswordResetInput is the payload for StartPasswordReset.
type StartPasswordResetInput struct {
	Email string
	// RedirectURL is the page of yours a reset link opens (one of the application's redirect
	// URLs), for applications that use reset links. Optional.
	RedirectURL string
}

// StartPasswordReset emails a password reset code, or a link when the application uses reset
// links. It always resolves to {Status: "code_sent"} or {Status: "link_sent"}.
func (c *FoxLoginFrontend) StartPasswordReset(ctx context.Context, in StartPasswordResetInput) (*SignUpResult, error) {
	var out SignUpResult
	host, err := c.hostForEmail(ctx, in.Email)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"email": in.Email}
	if in.RedirectURL != "" {
		body["redirect_url"] = in.RedirectURL
	}
	if err := c.postTo(ctx, host, "/v1/client/password_reset", body, &out); err != nil {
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
func (c *FoxLoginFrontend) ConfirmPasswordReset(ctx context.Context, in ConfirmPasswordResetInput) (*SignInResult, error) {
	host, err := c.hostForEmail(ctx, in.Email)
	if err != nil {
		return nil, err
	}
	return c.completeSignIn(ctx, host, "/v1/client/password_reset/confirm", map[string]any{
		"email":    in.Email,
		"code":     in.Code,
		"password": in.Password,
	})
}

// GetToken returns a valid access token, refreshing first when the stored one expires within
// 60 seconds. It returns ("", nil) when signed out. Concurrent calls share a single in-flight
// refresh: refresh tokens rotate, so two parallel refreshes would otherwise be detected by the
// server as token reuse and end the session.
func (c *FoxLoginFrontend) GetToken(ctx context.Context) (string, error) {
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
func (c *FoxLoginFrontend) Refresh(ctx context.Context) (string, error) {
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

func (c *FoxLoginFrontend) doRefresh(ctx context.Context) (string, error) {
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
	err := c.atAccountHost(ctx, http.MethodPost, "/v1/client/token", map[string]string{
		"X-Fox-Publishable-Key": c.key,
	}, map[string]any{"refresh_token": s.RefreshToken}, &t)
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

	if err := c.save(ctx, s.User, t, ""); err != nil {
		return "", err
	}
	return t.AccessToken, nil
}

// SignOut ends the session on the server, then clears it locally regardless of whether the
// server call succeeds (a network failure should not leave the device unable to sign out).
func (c *FoxLoginFrontend) SignOut(ctx context.Context) error {
	if err := c.ensureLoaded(ctx); err != nil {
		return err
	}
	c.mu.Lock()
	s := c.session
	c.mu.Unlock()
	host := c.sessionHost(ctx)

	if err := c.clear(ctx); err != nil {
		return err
	}
	if s != nil {
		_ = c.postTo(ctx, host, "/v1/client/sign_out", map[string]any{"refresh_token": s.RefreshToken}, nil)
	}
	return nil
}

// GetProfile returns the signed-in user, fresh from the server, with their profile, and
// updates the stored user. It returns an *Error with code signed_out (Status 401) when no one
// is signed in.
func (c *FoxLoginFrontend) GetProfile(ctx context.Context) (*User, error) {
	return c.profileRequest(ctx, http.MethodGet, nil)
}

// UpdateProfileInput is the payload for UpdateProfile. Leave a field nil to keep it.
type UpdateProfileInput struct {
	// Name is the new display name; a pointer to "" removes it.
	Name *string
	// Profile holds new values of the application's user fields marked "user can edit". A nil
	// or "" value removes the value unless the field is required.
	Profile map[string]any
}

// UpdateProfile lets the signed-in user change their own details: Name and the application's
// user fields marked "user can edit". It returns the updated user and updates the stored user
// (listeners registered with OnChange are notified). Errors: signed_out (401) when no one is
// signed in; field_not_editable, missing_field, invalid_field (400) and field_taken (409) with
// Details["field"] naming the field.
func (c *FoxLoginFrontend) UpdateProfile(ctx context.Context, in UpdateProfileInput) (*User, error) {
	body := map[string]any{}
	if in.Name != nil {
		body["name"] = core.NullableString(*in.Name)
	}
	if in.Profile != nil {
		body["profile"] = in.Profile
	}
	return c.profileRequest(ctx, http.MethodPatch, body)
}

func (c *FoxLoginFrontend) profileRequest(ctx context.Context, method string, body any) (*User, error) {
	token, err := c.GetToken(ctx)
	if err != nil {
		return nil, err
	}
	if token == "" {
		return nil, &Error{Status: 401, Code: "signed_out", Message: "Sign in first."}
	}
	var u User
	if err := c.atAccountHost(ctx, method, "/v1/client/profile", map[string]string{
		"X-Fox-Publishable-Key": c.key,
		"Authorization":         "Bearer " + token,
	}, body, &u); err != nil {
		return nil, err
	}
	if err := c.updateStoredUser(ctx, u); err != nil {
		return nil, err
	}
	return &u, nil
}

func (c *FoxLoginFrontend) updateStoredUser(ctx context.Context, u User) error {
	c.mu.Lock()
	if c.session == nil {
		c.mu.Unlock()
		return nil
	}
	next := *c.session
	next.User = u
	c.session = &next
	c.mu.Unlock()
	raw, err := json.Marshal(&next)
	if err != nil {
		return &Error{Status: 0, Code: "storage_error", Message: fmt.Sprintf("could not encode session: %v", err)}
	}
	if err := c.storage.Set(ctx, c.storageKey, string(raw)); err != nil {
		return &Error{Status: 0, Code: "storage_error", Message: fmt.Sprintf("could not write session storage: %v", err)}
	}
	c.emit(AuthState{SignedIn: true, User: &u})
	return nil
}

var tokenRegion = regexp.MustCompile(`^[a-z]+_([a-z]{2})_`)

// hostOfToken returns the host of the region a token names ("prt_tr_…", "fit_eu_…"), or the
// entry host when the token names none.
func (c *FoxLoginFrontend) hostOfToken(ctx context.Context, token, prefix string) string {
	if strings.HasPrefix(token, prefix+"_") {
		if m := tokenRegion.FindStringSubmatch(token); m != nil {
			return c.hostOf(ctx, strings.ToUpper(m[1]))
		}
	}
	return c.entryHost(ctx)
}

// wrongRegionHost returns the host to retry at for a 409 wrong_region answer, or "".
func (c *FoxLoginFrontend) wrongRegionHost(err error) string {
	var fe *Error
	wrongHost, _ := core.DetailString(err, "host")
	if !errors.As(err, &fe) || fe.Code != "wrong_region" || wrongHost == "" {
		return ""
	}
	region, _ := core.DetailString(err, "region")
	if h, ok := c.hostOverrides[strings.ToUpper(region)]; ok {
		return h
	}
	return strings.TrimRight(wrongHost, "/")
}

// postFollowingRegion posts, following one wrong_region answer. It returns the host that
// answered.
func (c *FoxLoginFrontend) postFollowingRegion(ctx context.Context, host, path string, body, out any) (string, error) {
	err := c.postTo(ctx, host, path, body, out)
	if err == nil {
		return host, nil
	}
	next := c.wrongRegionHost(err)
	if next == "" {
		return "", err
	}
	if err := c.postTo(ctx, next, path, body, out); err != nil {
		return "", err
	}
	return next, nil
}

// authed performs a call for the signed-in user, at their region.
func (c *FoxLoginFrontend) authed(ctx context.Context, method, path string, body, out any) error {
	token, err := c.GetToken(ctx)
	if err != nil {
		return err
	}
	if token == "" {
		return &Error{Status: 401, Code: "signed_out", Message: "Sign in first."}
	}
	return c.atAccountHost(ctx, method, path, map[string]string{
		"X-Fox-Publishable-Key": c.key,
		"Authorization":         "Bearer " + token,
	}, body, out)
}

func (c *FoxLoginFrontend) mfaHost(mfaToken string) string {
	c.routeMu.Lock()
	defer c.routeMu.Unlock()
	if host := c.mfaHosts[mfaToken]; host != "" {
		return host
	}
	return c.entryHostNow()
}

// StartSignUpInput is the payload for StartSignUp.
type StartSignUpInput struct {
	Email   string
	Country string
}

// StartSignUp is step 1 of a sign-up in steps: it emails a code to the address. It always
// resolves to {Status: "verification_sent"}. The request goes to the region of Country (and
// follows one wrong_region answer). A malformed Email fails with invalid_email (Status 0)
// before anything is sent.
func (c *FoxLoginFrontend) StartSignUp(ctx context.Context, in StartSignUpInput) (*SignUpResult, error) {
	if !core.IsValidEmail(in.Email) {
		return nil, &Error{Status: 0, Code: "invalid_email", Message: "Enter a valid email address.", Details: map[string]any{"field": "email"}}
	}
	first := c.hostOf(ctx, c.RegionForCountry(ctx, in.Country))
	host, err := c.postFollowingRegion(ctx, first, "/v1/client/sign_up/start", map[string]any{"email": in.Email, "country": in.Country}, nil)
	if err != nil {
		return nil, err
	}
	c.routeMu.Lock()
	c.emailHosts[strings.ToLower(strings.TrimSpace(in.Email))] = host
	c.routeMu.Unlock()
	return &SignUpResult{Status: "verification_sent"}, nil
}

// CheckSignUpCodeInput is the payload for CheckSignUpCode.
type CheckSignUpCodeInput struct {
	Email string
	Code  string
}

// CheckSignUpCode is step 2: is the emailed code right? {Status: "code_valid"}. The code
// stays usable for CompleteSignUp.
func (c *FoxLoginFrontend) CheckSignUpCode(ctx context.Context, in CheckSignUpCodeInput) (*SignUpResult, error) {
	host, err := c.hostForEmail(ctx, in.Email)
	if err != nil {
		return nil, err
	}
	var out SignUpResult
	if err := c.postTo(ctx, host, "/v1/client/sign_up/code", map[string]any{"email": in.Email, "code": in.Code}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CompleteSignUpInput is the payload for CompleteSignUp. Name and Profile are optional.
type CompleteSignUpInput struct {
	Email    string
	Code     string
	Password string
	Name     string
	Profile  map[string]any
}

// CompleteSignUp is step 3: it creates the account with the code, the password and the
// profile, and signs in.
func (c *FoxLoginFrontend) CompleteSignUp(ctx context.Context, in CompleteSignUpInput) (*SignInResult, error) {
	if err := core.CheckProfilePhone(in.Profile); err != nil {
		return nil, err
	}
	host, err := c.hostForEmail(ctx, in.Email)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"email": in.Email, "code": in.Code, "password": in.Password}
	if in.Name != "" {
		body["name"] = in.Name
	}
	if in.Profile != nil {
		body["profile"] = in.Profile
	}
	return c.completeSignIn(ctx, host, "/v1/client/sign_up/complete", body)
}

// CheckPasswordResetLink reports whether the token of a password reset link ("prt_…") is
// still usable: {Status: "valid"}. It is sent to the region the token names.
func (c *FoxLoginFrontend) CheckPasswordResetLink(ctx context.Context, token string) (*SignUpResult, error) {
	var out SignUpResult
	if err := c.postTo(ctx, c.hostOfToken(ctx, token, "prt"), "/v1/client/password_reset/link/check", map[string]any{"token": token}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ConfirmPasswordResetLinkInput is the payload for ConfirmPasswordResetLink.
type ConfirmPasswordResetLinkInput struct {
	Token    string
	Password string
}

// ConfirmPasswordResetLink sets the new password with the token of a reset link, ends all
// other sessions and signs in.
func (c *FoxLoginFrontend) ConfirmPasswordResetLink(ctx context.Context, in ConfirmPasswordResetLinkInput) (*SignInResult, error) {
	return c.completeSignIn(ctx, c.hostOfToken(ctx, in.Token, "prt"), "/v1/client/password_reset/link/confirm",
		map[string]any{"token": in.Token, "password": in.Password})
}

// replaceAccess stores the access token a step-up returned; the refresh token stays.
func (c *FoxLoginFrontend) replaceAccess(ctx context.Context, accessToken string, expiresIn int64, sessionID string) error {
	c.mu.Lock()
	if c.session == nil || accessToken == "" {
		c.mu.Unlock()
		return nil
	}
	next := *c.session
	next.AccessToken = accessToken
	next.ExpiresAt = time.Now().Add(time.Duration(expiresIn) * time.Second)
	if sessionID != "" {
		next.SessionID = sessionID
	}
	c.mu.Unlock()

	raw, err := json.Marshal(&next)
	if err != nil {
		return &Error{Status: 0, Code: "storage_error", Message: fmt.Sprintf("could not encode session: %v", err)}
	}
	if err := c.storage.Set(ctx, c.storageKey, string(raw)); err != nil {
		return &Error{Status: 0, Code: "storage_error", Message: fmt.Sprintf("could not write session storage: %v", err)}
	}
	c.mu.Lock()
	c.session = &next
	c.mu.Unlock()
	user := next.User
	c.emit(AuthState{SignedIn: true, User: &user})
	return nil
}
