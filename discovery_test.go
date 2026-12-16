package foxlogin_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	foxlogin "github.com/METANETSOFT/foxlogin-go"
	"github.com/golang-jwt/jwt/v5"
)

// SDK contract 0.11: hosts and paths come from the discovery document
// (GET /.well-known/foxlogin-configuration, docs/discovery.md).

// today is a document as the server builds it today, from api/openapi.yaml.
func today(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("testdata/foxlogin-configuration.json")
	if err != nil {
		t.Fatal(err)
	}
	var d map[string]any
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func sub(m map[string]any, keys ...string) map[string]any {
	for _, k := range keys {
		m = m[k].(map[string]any)
	}
	return m
}

// withUSRegion is today's document plus a region US that no SDK release knows, on a host of
// its own.
func withUSRegion(t *testing.T) map[string]any {
	d := today(t)
	jwks := "https://us-east.auth.foxlogin.app/.well-known/jwks.json"
	sub(d, "regions")["US"] = map[string]any{"host": "https://us-east.auth.foxlogin.app", "jwks_uri": jwks, "status": "active"}
	d["jwks_uris"] = append(d["jwks_uris"].([]any), jwks)
	return d
}

type call struct {
	Method, Host, Path, Query string
	Header                    http.Header
	Body                      map[string]any
}

type reply struct {
	Status int
	Body   any
}

// fakeFox serves doc (or docStatus, or a network error) at the discovery path of every host,
// with an ETag and If-None-Match → 304, and answers API calls from routes keyed
// "METHOD host/path" or "METHOD /path" (escaped path).
type fakeFox struct {
	mu           sync.Mutex
	doc          map[string]any
	docStatus    int
	netErr       bool
	etag         string
	cacheControl string
	routes       map[string]func(c call) reply
	calls        []call
}

func (f *fakeFox) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := call{Method: r.Method, Host: r.URL.Host, Path: r.URL.EscapedPath(), Query: r.URL.RawQuery, Header: r.Header.Clone()}
	if r.Body != nil {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &c.Body)
	}
	f.calls = append(f.calls, c)
	respond := func(status int, body any, header http.Header) *http.Response {
		if header == nil {
			header = http.Header{}
		}
		var buf []byte
		if body != nil {
			buf, _ = json.Marshal(body)
			header.Set("Content-Type", "application/json")
		}
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(bytes.NewReader(buf)), Request: r}
	}
	if r.URL.Path == foxlogin.DiscoveryPath {
		if f.netErr {
			return nil, errors.New("connection refused")
		}
		if f.docStatus != 0 {
			return respond(f.docStatus, map[string]any{"error": map[string]any{"code": "discovery_unavailable", "message": "x"}}, nil), nil
		}
		etag := f.etag
		if etag == "" {
			etag = "v1"
		}
		etag = `"` + etag + `"`
		cc := f.cacheControl
		if cc == "" {
			cc = "public, max-age=300"
		}
		h := http.Header{"Etag": {etag}, "Cache-Control": {cc}}
		if r.Header.Get("If-None-Match") == etag {
			return respond(http.StatusNotModified, nil, h), nil
		}
		return respond(200, f.doc, h), nil
	}
	route := f.routes[r.Method+" "+r.URL.Host+c.Path]
	if route == nil {
		route = f.routes[r.Method+" "+c.Path]
	}
	if route == nil {
		return respond(404, map[string]any{"error": map[string]any{"code": "not_found", "message": r.Method + " " + r.URL.Host + c.Path}}, nil), nil
	}
	out := route(c)
	if out.Status == 0 {
		out.Status = 200
	}
	return respond(out.Status, out.Body, nil), nil
}

func (f *fakeFox) client() *http.Client { return &http.Client{Transport: f} }

func (f *fakeFox) docs() []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []call
	for _, c := range f.calls {
		if c.Path == foxlogin.DiscoveryPath {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeFox) api() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if c.Path != foxlogin.DiscoveryPath {
			out = append(out, c.Host+c.Path)
		}
	}
	return out
}

func hosts(cs []call) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.Host
	}
	return out
}

func fixed(body any) func(call) reply { return func(call) reply { return reply{Body: body} } }

func usUser() map[string]any {
	return map[string]any{"id": "usr_us_1", "region": "US", "email": "sam@example.com", "email_verified": true, "name": "Sam", "country": "US", "status": "active", "labels": map[string]any{}, "created_at": "2026-12-11T00:00:00Z", "last_sign_in_at": nil}
}

func euUser() map[string]any {
	u := usUser()
	u["id"], u["region"] = "usr_eu_1", "EU"
	return u
}

func signedIn(user map[string]any, n int) map[string]any {
	return map[string]any{"user": user, "session_id": "ses_1", "access_token": fmt.Sprintf("at%d", n), "refresh_token": fmt.Sprintf("rt%d", n), "token_type": "Bearer", "expires_in": 600}
}

func eq(t *testing.T, what string, got, want any) {
	t.Helper()
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(want)
	if string(g) != string(w) {
		t.Fatalf("%s = %s, want %s", what, g, w)
	}
}

func code(err error) string {
	var fe *foxlogin.Error
	if errors.As(err, &fe) {
		return fe.Code
	}
	return fmt.Sprint(err)
}

// clock is a settable clock for the discovery cache.
type clock struct{ t0, now time.Time }

func newClock() *clock         { n := time.Now(); return &clock{t0: n, now: n} }
func (c *clock) at() time.Time { return c.now }
func (c *clock) later(d time.Duration) {
	c.now = c.t0.Add(d)
}

func TestDiscoveryNewRegionIsUsedForTheAccountsCalls(t *testing.T) {
	ctx := context.Background()
	f := &fakeFox{doc: withUSRegion(t), routes: map[string]func(call) reply{
		"POST eu.auth.foxlogin.app/v1/client/locate":       fixed(map[string]any{"region": "US", "host": "https://us-east.auth.foxlogin.app"}),
		"POST us-east.auth.foxlogin.app/v1/client/sign_in": fixed(signedIn(usUser(), 1)),
		"GET us-east.auth.foxlogin.app/v1/client/profile":  fixed(usUser()),
		"POST us-east.auth.foxlogin.app/v1/client/token":   fixed(signedIn(nil, 2)),
	}}
	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: f.client()})
	if _, err := c.SignIn(ctx, foxlogin.SignInInput{Email: "sam@example.com", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	eq(t, "account host", c.AccountHost(ctx), "https://us-east.auth.foxlogin.app")
	if _, err := c.GetProfile(ctx); err != nil {
		t.Fatal(err)
	}
	if tok, err := c.Refresh(ctx); err != nil || tok != "at2" {
		t.Fatalf("refresh = %q, %v", tok, err)
	}
	eq(t, "calls", f.api(), []string{
		"eu.auth.foxlogin.app/v1/client/locate",
		"us-east.auth.foxlogin.app/v1/client/sign_in",
		"us-east.auth.foxlogin.app/v1/client/profile",
		"us-east.auth.foxlogin.app/v1/client/token",
	})
	// Read once, from the publishable key's region; every later call used the copy.
	eq(t, "document reads", hosts(f.docs()), []string{"eu.auth.foxlogin.app"})
}

func TestDiscoveryPublishableKeyOfAnUnknownRegion(t *testing.T) {
	f := &fakeFox{doc: withUSRegion(t), routes: map[string]func(call) reply{
		"GET us-east.auth.foxlogin.app/v1/client/app": fixed(map[string]any{"id": "app_1"}),
	}}
	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_us_x", HTTPClient: f.client(), DiscoveryURL: "https://api.foxlogin.app"})
	cfg, err := c.GetAppConfig(context.Background())
	if err != nil || cfg.ID != "app_1" {
		t.Fatalf("app config = %+v, %v", cfg, err)
	}
	eq(t, "document reads", hosts(f.docs()), []string{"api.foxlogin.app"})
}

func TestDiscoveryMovedPathIsUsedByTypedMethodsAndURLBuilders(t *testing.T) {
	ctx := context.Background()
	d := today(t)
	sub(d, "operations")["client.sign_in"] = map[string]any{"method": "POST", "path": "/v2/client/sign_in", "server": "region"}
	sub(d, "operations")["hosted.sign_in"] = map[string]any{"method": "GET", "path": "/pages/sign-in", "server": "hosted"}
	sub(d, "regions", "EU")["host"] = "https://eu2.auth.foxlogin.app"
	f := &fakeFox{doc: d, routes: map[string]func(call) reply{
		"POST /v1/client/locate":                       fixed(map[string]any{"region": "EU", "host": "https://eu2.auth.foxlogin.app"}),
		"POST eu2.auth.foxlogin.app/v2/client/sign_in": fixed(signedIn(euUser(), 1)),
	}}
	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: f.client()})
	if _, err := c.SignIn(ctx, foxlogin.SignInInput{Email: "a@example.com", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	eq(t, "user", c.State().User.ID, "usr_eu_1")
	raw, err := c.HostedSignInURL(foxlogin.HostedSignInURLInput{RedirectURI: "https://app.example/cb", State: "s", CodeChallenge: "c"})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	eq(t, "hosted url", u.Host+u.Path, "eu2.auth.foxlogin.app/pages/sign-in")
}

func TestDiscoveryRequestReachesOperationsWithoutAMethod(t *testing.T) {
	ctx := context.Background()
	d := today(t)
	sub(d, "operations")["client.widgets.get"] = map[string]any{"method": "GET", "path": "/v1/client/widgets/{widget_id}", "server": "region"}
	sub(d, "operations")["users.notes.add"] = map[string]any{"method": "POST", "path": "/v1/applications/{app_id}/users/{user_id}/notes", "server": "management"}
	f := &fakeFox{doc: d, routes: map[string]func(call) reply{
		"POST /v1/client/locate":  fixed(map[string]any{"region": "EU", "host": "https://eu.auth.foxlogin.app"}),
		"POST /v1/client/sign_in": fixed(signedIn(euUser(), 1)),
		"GET eu.auth.foxlogin.app/v1/client/widgets/w%201": func(c call) reply {
			return reply{Body: map[string]any{"id": "w 1", "auth": c.Header.Get("Authorization"), "q": c.Query}}
		},
		"POST api.foxlogin.app/v1/applications/app_1/users/usr_eu_1/notes": func(c call) reply {
			return reply{Status: 201, Body: map[string]any{"text": c.Body["text"], "auth": c.Header.Get("Authorization")}}
		},
	}}
	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: f.client()})
	if _, err := c.SignIn(ctx, foxlogin.SignInInput{Email: "a@example.com", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	var w map[string]any
	if err := c.Request(ctx, "client.widgets.get", foxlogin.RequestOptions{Params: map[string]string{"widget_id": "w 1"}, Query: url.Values{"expand": {"all"}}}, &w); err != nil {
		t.Fatal(err)
	}
	eq(t, "widget", w, map[string]any{"id": "w 1", "auth": "Bearer at1", "q": "expand=all"})

	admin, _ := foxlogin.NewAdminClient(foxlogin.AdminOptions{SecretKey: "sk_live_eu_x", HTTPClient: f.client()})
	var note map[string]any
	if err := admin.Request(ctx, "users.notes.add", foxlogin.RequestOptions{Params: map[string]string{"app_id": "app_1", "user_id": "usr_eu_1"}, Body: map[string]any{"text": "hi"}}, &note); err != nil {
		t.Fatal(err)
	}
	eq(t, "note", note, map[string]any{"text": "hi", "auth": "Bearer sk_live_eu_x"})
	// The document is public: the secret key is never sent to read it.
	for _, d := range f.docs() {
		if d.Header.Get("Authorization") != "" {
			t.Fatal("the discovery read carried Authorization")
		}
	}
	eq(t, "client with a management operation", code(c.Request(ctx, "users.notes.add", foxlogin.RequestOptions{Params: map[string]string{"app_id": "a", "user_id": "u"}}, nil)), "wrong_server")
	eq(t, "missing parameter", code(admin.Request(ctx, "users.notes.add", foxlogin.RequestOptions{Params: map[string]string{"app_id": "a"}}, nil)), "missing_parameter")
	eq(t, "unknown operation", code(admin.Request(ctx, "nothing.here", foxlogin.RequestOptions{}, nil)), "unknown_operation")
	start, err := c.OperationURL(ctx, "oauth.start", foxlogin.RequestOptions{Params: map[string]string{"provider": "github"}})
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "oauth start", start, "https://eu.auth.foxlogin.app/v1/oauth/github/start")
}

func TestDiscoveryTypedManagementMethodsTakeHostAndPathFromTheDocument(t *testing.T) {
	d := today(t)
	d["management_api"] = "https://mgmt.foxlogin.app"
	sub(d, "operations")["users.get"] = map[string]any{"method": "GET", "path": "/v2/apps/{app_id}/people/{user_id}", "server": "management"}
	f := &fakeFox{doc: d, routes: map[string]func(call) reply{
		"GET mgmt.foxlogin.app/v2/apps/app_1/people/usr%2F1": fixed(map[string]any{"id": "usr/1"}),
	}}
	admin, _ := foxlogin.NewAdminClient(foxlogin.AdminOptions{SecretKey: "sk_live_eu_x", HTTPClient: f.client()})
	u, err := admin.Users.Get(context.Background(), "app_1", "usr/1")
	if err != nil || u.ID != "usr/1" {
		t.Fatalf("user = %+v, %v", u, err)
	}
	eq(t, "document reads", hosts(f.docs()), []string{"api.foxlogin.app"})
}

func TestDiscoveryDownWithoutACopyUsesTheBuiltIns(t *testing.T) {
	ctx := context.Background()
	f := &fakeFox{docStatus: 503, routes: map[string]func(call) reply{
		"POST eu.auth.foxlogin.app/v1/client/sign_in": fixed(signedIn(euUser(), 1)),
		"POST /v1/client/locate":                      func(call) reply { return reply{Status: 404, Body: map[string]any{}} },
	}}
	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: f.client()})
	if _, err := c.SignIn(ctx, foxlogin.SignInInput{Email: "a@example.com", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	eq(t, "signed in", c.State().SignedIn, true)
	eq(t, "management api", c.GetDiscovery(ctx).ManagementAPI, "https://api.foxlogin.app")
	// A failed read is not repeated for every call.
	eq(t, "document reads", len(f.docs()), 1)

	// A network error (not an HTTP answer) is the same.
	down := &fakeFox{netErr: true}
	admin, _ := foxlogin.NewAdminClient(foxlogin.AdminOptions{SecretKey: "sk_live_eu_x", HTTPClient: down.client()})
	_, err := admin.Users.Get(ctx, "app_1", "u1")
	eq(t, "error", code(err), "not_found")
	eq(t, "call", down.api(), []string{"api.foxlogin.app/v1/applications/app_1/users/u1"})
}

func TestDiscoveryDownAfterAGoodReadKeepsTheLastCopyAlsoFromStorage(t *testing.T) {
	ctx := context.Background()
	clk := newClock()
	routes := map[string]func(call) reply{
		"POST /v1/client/locate":                           fixed(map[string]any{"region": "US", "host": "https://us-east.auth.foxlogin.app"}),
		"POST us-east.auth.foxlogin.app/v1/client/sign_in": fixed(signedIn(usUser(), 1)),
		"GET us-east.auth.foxlogin.app/v1/client/profile":  fixed(usUser()),
	}
	f := &fakeFox{doc: withUSRegion(t), routes: routes}
	storage := foxlogin.NewMemoryStorage()
	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: f.client(), Storage: storage})
	foxlogin.SetDiscoveryClock(c, clk.at)
	if _, err := c.SignIn(ctx, foxlogin.SignInInput{Email: "sam@example.com", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.docStatus = 503
	f.mu.Unlock()
	clk.later(301 * time.Second) // older than max-age: revalidated in the background, which fails
	if _, err := c.GetProfile(ctx); err != nil {
		t.Fatal(err)
	}
	foxlogin.WaitDiscovery(c)
	if _, err := c.GetProfile(ctx); err != nil {
		t.Fatal(err)
	}
	eq(t, "calls", f.api()[1:], []string{"us-east.auth.foxlogin.app/v1/client/sign_in", "us-east.auth.foxlogin.app/v1/client/profile", "us-east.auth.foxlogin.app/v1/client/profile"})
	eq(t, "document reads", len(f.docs()), 2)
	eq(t, "US host", c.GetDiscovery(ctx).Regions["US"].Host, "https://us-east.auth.foxlogin.app")

	// A new process, Fox Login still down: the copy in storage.
	down := &fakeFox{docStatus: 503, routes: routes}
	again, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: down.client(), Storage: storage})
	eq(t, "US host from storage", again.GetDiscovery(ctx).Regions["US"].Host, "https://us-east.auth.foxlogin.app")
	u, err := again.OperationURL(ctx, "client.profile.get", foxlogin.RequestOptions{Region: "US"})
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "profile url", u, "https://us-east.auth.foxlogin.app/v1/client/profile")
}

func TestDiscoveryRefusesHostsOutsideFoxloginApp(t *testing.T) {
	ctx := context.Background()
	for _, evil := range []string{"https://eu.auth.foxlogin.app.evil.example", "https://evil.example", "http://eu.auth.foxlogin.app", "https://user@eu.auth.foxlogin.app"} {
		for _, part := range []string{"region", "management", "jwks"} {
			d := today(t)
			switch part {
			case "region":
				sub(d, "regions", "EU")["host"] = evil
			case "management":
				d["management_api"] = evil
			case "jwks":
				d["jwks_uris"] = []any{evil + "/.well-known/jwks.json"}
			}
			c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: (&fakeFox{doc: d}).client()})
			used := c.GetDiscovery(ctx)
			if _, ok := used.Regions["EU"]; ok || used.ManagementAPI != "https://api.foxlogin.app" {
				t.Fatalf("%s %s: the document was used: %+v", part, evil, used.Regions)
			}
		}
	}

	// After a good copy, a tampered one is not taken.
	clk := newClock()
	f := &fakeFox{doc: withUSRegion(t)}
	admin, _ := foxlogin.NewAdminClient(foxlogin.AdminOptions{SecretKey: "sk_live_eu_x", HTTPClient: f.client(), DiscoveryURL: "https://api.foxlogin.app/"})
	foxlogin.SetDiscoveryClock(admin, clk.at)
	eq(t, "US host", admin.GetDiscovery(ctx).Regions["US"].Host, "https://us-east.auth.foxlogin.app")
	f.mu.Lock()
	f.doc = withUSRegion(t)
	sub(f.doc, "regions", "US")["host"] = "https://collector.example"
	f.etag = "v2"
	f.mu.Unlock()
	clk.later(301 * time.Second)
	admin.GetDiscovery(ctx)
	foxlogin.WaitDiscovery(admin)
	eq(t, "document reads", len(f.docs()), 2)
	eq(t, "US host after a tampered answer", admin.GetDiscovery(ctx).Regions["US"].Host, "https://us-east.auth.foxlogin.app")
}

func TestDiscoveryOtherHostsOnlyWhenAllowedHTTPOnlyOnLocalhost(t *testing.T) {
	ctx := context.Background()
	local := today(t)
	local["management_api"] = "http://localhost:8080"
	sub(local, "regions", "EU")["host"] = "http://localhost:8081"
	sub(local, "regions", "EU")["jwks_uri"] = "http://localhost:8081/.well-known/jwks.json"
	local["jwks_uris"] = []any{"http://localhost:8081/.well-known/jwks.json"}
	// Not allowed: refused.
	plain, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: (&fakeFox{doc: local}).client()})
	if _, ok := plain.GetDiscovery(ctx).Regions["EU"]; ok {
		t.Fatal("a localhost document was used without an override")
	}
	// A custom BaseURL trusts its own host (all ports of it).
	f := &fakeFox{doc: local, routes: map[string]func(call) reply{
		"GET localhost:8081/v1/client/ip": fixed(map[string]any{"country": "DE", "sign_up_allowed": true, "sign_in_allowed": true, "ip_check": false}),
	}}
	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: "http://localhost:8081", HTTPClient: f.client()})
	eq(t, "EU host", c.GetDiscovery(ctx).Regions["EU"].Host, "http://localhost:8081")
	if _, err := c.CheckIP(ctx); err != nil {
		t.Fatal(err)
	}
	eq(t, "document read at", f.docs()[0].Host, "localhost:8081")
	// AllowedHosts: https anywhere listed; http still only on localhost.
	staging := today(t)
	sub(staging, "regions", "EU")["host"] = "https://eu.auth.staging.example"
	ok, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: (&fakeFox{doc: staging}).client(), AllowedHosts: []string{"eu.auth.staging.example"}})
	eq(t, "allowed host", ok.GetDiscovery(ctx).Regions["EU"].Host, "https://eu.auth.staging.example")
	staging = today(t)
	sub(staging, "regions", "EU")["host"] = "http://eu.auth.staging.example"
	refused, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: (&fakeFox{doc: staging}).client(), AllowedHosts: []string{"eu.auth.staging.example"}})
	if _, found := refused.GetDiscovery(ctx).Regions["EU"]; found {
		t.Fatal("http on an allowed host that is not localhost was used")
	}
}

func TestDiscoveryETagRevalidationAfterMaxAge(t *testing.T) {
	ctx := context.Background()
	clk := newClock()
	f := &fakeFox{doc: withUSRegion(t), cacheControl: "public, max-age=60", routes: map[string]func(call) reply{
		"GET api.foxlogin.app/v1/applications": fixed(map[string]any{"data": []any{}}),
	}}
	admin, _ := foxlogin.NewAdminClient(foxlogin.AdminOptions{SecretKey: "sk_live_eu_x", HTTPClient: f.client(), DiscoveryURL: "https://api.foxlogin.app/.well-known/foxlogin-configuration"})
	foxlogin.SetDiscoveryClock(admin, clk.at)
	list := func() {
		if _, err := admin.Applications.List(ctx); err != nil {
			t.Fatal(err)
		}
	}
	list()
	clk.later(59 * time.Second)
	list()
	eq(t, "reads while fresh (max-age=60)", len(f.docs()), 1)
	clk.later(61 * time.Second)
	list()
	foxlogin.WaitDiscovery(admin)
	docs := f.docs()
	eq(t, "reads", len(docs), 2)
	eq(t, "first If-None-Match", docs[0].Header.Get("If-None-Match"), "")
	eq(t, "second If-None-Match", docs[1].Header.Get("If-None-Match"), `"v1"`)
	// 304: the copy stays and is fresh again.
	eq(t, "US host", admin.GetDiscovery(ctx).Regions["US"].Host, "https://us-east.auth.foxlogin.app")
	clk.later(91 * time.Second)
	list()
	eq(t, "reads after the 304", len(f.docs()), 2)
	// A changed document (new ETag) replaces the copy on the next revalidation.
	f.mu.Lock()
	f.etag, f.doc = "v2", today(t)
	f.mu.Unlock()
	clk.later(123 * time.Second)
	admin.GetDiscovery(ctx)
	foxlogin.WaitDiscovery(admin)
	if _, found := admin.GetDiscovery(ctx).Regions["US"]; found {
		t.Fatal("the changed document was not taken")
	}
}

func TestDiscoveryVerifyTokenUsesTheDocumentsKeySetsAndIssuer(t *testing.T) {
	ctx := context.Background()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	jwk := map[string]any{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(pub), "kid": "us-v1", "alg": "EdDSA", "use": "sig"}
	empty := fixed(map[string]any{"keys": []any{}})
	f := &fakeFox{doc: today(t), routes: map[string]func(call) reply{
		"GET eu.auth.foxlogin.app/.well-known/jwks.json":      empty,
		"GET tr.auth.foxlogin.app/.well-known/jwks.json":      empty,
		"GET us-east.auth.foxlogin.app/.well-known/jwks.json": fixed(map[string]any{"keys": []any{jwk}}),
	}}
	client := f.client()
	sign := func(issuer string) string {
		now := time.Now()
		tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{"iss": issuer, "sub": "usr_us_1", "rgn": "US", "app": "app_1", "iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix()})
		tok.Header["kid"] = "us-v1"
		s, err := tok.SignedString(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	token := sign("https://id.foxlogin.app")
	// Today's document has no US region: the key is unknown.
	_, err := foxlogin.VerifyToken(ctx, token, foxlogin.VerifyOptions{HTTPClient: client})
	eq(t, "before the region exists", code(err), "invalid_token")
	// The region is added: an unknown kid reads the document again (once its copy is older than
	// the 30 s cooldown), then its key sets.
	d := withUSRegion(t)
	d["issuer"] = "https://id.foxlogin.app"
	f.mu.Lock()
	f.doc, f.etag = d, "v2"
	f.mu.Unlock()
	foxlogin.AgeSharedDiscovery(client, "", 31*time.Second)
	claims, err := foxlogin.VerifyToken(ctx, token, foxlogin.VerifyOptions{HTTPClient: client, MultiApp: true})
	if err != nil || claims.Subject != "usr_us_1" {
		t.Fatalf("claims = %+v, %v", claims, err)
	}
	found := false
	for _, c := range f.calls {
		found = found || c.Host == "us-east.auth.foxlogin.app"
	}
	if !found {
		t.Fatal("the new region's key set was not read")
	}
	// The issuer is the document's: the default one is now refused, an explicit option wins.
	other := sign("https://api.foxlogin.app")
	_, err = foxlogin.VerifyToken(ctx, other, foxlogin.VerifyOptions{HTTPClient: client, MultiApp: true})
	eq(t, "default issuer", code(err), "invalid_token")
	if _, err := foxlogin.VerifyToken(ctx, other, foxlogin.VerifyOptions{HTTPClient: client, Issuer: "https://api.foxlogin.app", MultiApp: true}); err != nil {
		t.Fatal(err)
	}
	// An unknown kid within 30 s of the last read does not read the document again.
	reads := len(f.docs())
	stray := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{"iss": "https://id.foxlogin.app", "sub": "u", "exp": time.Now().Add(time.Minute).Unix()})
	stray.Header["kid"] = "nobody"
	strayToken, _ := stray.SignedString(priv)
	_, err = foxlogin.VerifyToken(ctx, strayToken, foxlogin.VerifyOptions{HTTPClient: client, MultiApp: true})
	eq(t, "unknown kid", code(err), "invalid_token")
	eq(t, "document reads after an unknown kid", len(f.docs()), reads)
}
