package foxlogin_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	foxlogin "github.com/METANETSOFT/foxlogin-go"
)

func testUser() foxlogin.User {
	return foxlogin.User{
		ID:            "usr_eu_1",
		Region:        "EU",
		Email:         strPtr("a@b.com"),
		EmailVerified: true,
		Name:          nil,
		Country:       "DE",
		Status:        "active",
		Labels:        foxlogin.Labels{},
		CreatedAt:     "2026-12-02T00:00:00Z",
		LastSignInAt:  nil,
	}
}

func strPtr(s string) *string { return &s }

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if body != nil {
		_ = json.NewEncoder(w).Encode(body)
	}
}

func TestRegionFromPublishableKey(t *testing.T) {
	region, err := foxlogin.RegionFromPublishableKey("pk_live_tr_abc")
	if err != nil || region != "tr" {
		t.Fatalf("region = %q, err = %v", region, err)
	}

	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if c.BaseURL() != "https://eu.auth.foxlogin.app" {
		t.Fatalf("BaseURL = %q", c.BaseURL())
	}

	if _, err := foxlogin.RegionFromPublishableKey("pk_live_abc"); err == nil {
		t.Fatal("expected an error for a malformed publishable key")
	} else {
		var fe *foxlogin.Error
		if !errors.As(err, &fe) {
			t.Fatalf("expected *foxlogin.Error, got %T", err)
		}
	}
}

func TestSignInStoresSessionAndSendsHeader(t *testing.T) {
	var gotHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/client/sign_in" {
			writeJSON(w, 404, map[string]any{"error": map[string]any{"code": "not_found", "message": "nope"}})
			return
		}
		gotHeader = r.Header.Get("X-Fox-Publishable-Key")
		writeJSON(w, 200, map[string]any{
			"user": testUser(), "session_id": "ses_1", "access_token": "at1", "refresh_token": "rt1",
			"token_type": "Bearer", "expires_in": 600,
		})
	}))
	defer srv.Close()

	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}

	var states []bool
	var mu sync.Mutex
	c.OnChange(func(s foxlogin.AuthState) {
		mu.Lock()
		states = append(states, s.SignedIn)
		mu.Unlock()
	})

	ctx := context.Background()
	result, err := c.SignIn(ctx, foxlogin.SignInInput{Email: "a@b.com", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if result.MFARequired {
		t.Fatal("did not expect MFA")
	}
	if result.User.ID != "usr_eu_1" {
		t.Fatalf("user.ID = %q", result.User.ID)
	}
	if gotHeader != "pk_live_eu_x" {
		t.Fatalf("X-Fox-Publishable-Key = %q", gotHeader)
	}

	token, err := c.GetToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if token != "at1" {
		t.Fatalf("token = %q", token)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(states) != 1 || states[0] != true {
		t.Fatalf("states = %v", states)
	}
}

func TestConcurrentGetTokenSharesOneRefresh(t *testing.T) {
	var refreshCalls atomic.Int32
	var n atomic.Int32
	n.Store(1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/client/sign_in":
			writeJSON(w, 200, map[string]any{
				"user": testUser(), "session_id": "ses_1", "access_token": "at1", "refresh_token": "rt1",
				"token_type": "Bearer", "expires_in": 30,
			})
		case "/v1/client/token":
			refreshCalls.Add(1)
			time.Sleep(20 * time.Millisecond)
			next := n.Add(1)
			writeJSON(w, 200, map[string]any{
				"session_id": "ses_1", "access_token": fmt.Sprintf("at%d", next), "refresh_token": fmt.Sprintf("rt%d", next),
				"token_type": "Bearer", "expires_in": 30,
			})
		default:
			writeJSON(w, 404, map[string]any{"error": map[string]any{"code": "not_found", "message": "nope"}})
		}
	}))
	defer srv.Close()

	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if _, err := c.SignIn(ctx, foxlogin.SignInInput{Email: "a@b.com", Password: "pw"}); err != nil {
		t.Fatal(err)
	}

	results := make([]string, 3)
	errs := make([]error, 3)
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], errs[i] = c.GetToken(ctx)
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("GetToken[%d]: %v", i, err)
		}
	}
	for i, tok := range results {
		if tok != "at2" {
			t.Fatalf("results[%d] = %q, want at2", i, tok)
		}
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("refresh calls = %d, want 1", refreshCalls.Load())
	}
}

func TestInvalidRefreshSignsOut(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/client/sign_in":
			writeJSON(w, 200, map[string]any{
				"user": testUser(), "session_id": "ses_1", "access_token": "at1", "refresh_token": "rt1",
				"token_type": "Bearer", "expires_in": 1,
			})
		case "/v1/client/token":
			writeJSON(w, 401, map[string]any{"error": map[string]any{"code": "invalid_refresh_token", "message": "x"}})
		default:
			writeJSON(w, 404, nil)
		}
	}))
	defer srv.Close()

	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := c.SignIn(ctx, foxlogin.SignInInput{Email: "a@b.com", Password: "pw"}); err != nil {
		t.Fatal(err)
	}

	token, err := c.GetToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		t.Fatalf("token = %q, want empty", token)
	}
	if c.State().SignedIn {
		t.Fatal("expected signed out")
	}
}

func TestErrorsCarryCodeStatusAndRetryAfter(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		writeJSON(w, 429, map[string]any{"error": map[string]any{"code": "rate_limited", "message": "slow", "retryable": true}})
	}))
	defer srv.Close()

	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_tr_x", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}

	_, err = c.SignIn(context.Background(), foxlogin.SignInInput{Email: "a@b.com", Password: "pw"})
	if err == nil {
		t.Fatal("expected an error")
	}
	var fe *foxlogin.Error
	if !errors.As(err, &fe) {
		t.Fatalf("expected *foxlogin.Error, got %T", err)
	}
	if fe.Code != "rate_limited" || fe.Status != 429 {
		t.Fatalf("code=%q status=%d", fe.Code, fe.Status)
	}
	if fe.RetryAfter == nil || *fe.RetryAfter != 60 {
		t.Fatalf("retryAfter = %v", fe.RetryAfter)
	}
	if !fe.Retryable {
		t.Fatal("expected retryable")
	}
}

func TestPasswordlessAndResetCallsHitTheRightPathsAndStoreTheSession(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == foxlogin.DiscoveryPath { // a server without discovery: the built-ins
			http.NotFound(w, r)
			return
		}
		if r.URL.Path != "/v1/client/locate" && r.URL.Path != "/v1/client/app" { // routing lookups
			paths = append(paths, r.URL.Path)
		}
		switch r.URL.Path {
		case "/v1/client/sign_in/email_code":
			writeJSON(w, 202, map[string]any{"status": "code_sent"})
		case "/v1/client/sign_in/email_code/verify":
			writeJSON(w, 200, map[string]any{
				"user": testUser(), "session_id": "ses_1", "access_token": "at7", "refresh_token": "rt7",
				"token_type": "Bearer", "expires_in": 600,
			})
		case "/v1/client/password_reset":
			writeJSON(w, 202, map[string]any{"status": "code_sent"})
		case "/v1/client/password_reset/confirm":
			writeJSON(w, 200, map[string]any{
				"user": testUser(), "session_id": "ses_1", "access_token": "at8", "refresh_token": "rt8",
				"token_type": "Bearer", "expires_in": 600,
			})
		default:
			writeJSON(w, 404, map[string]any{"error": map[string]any{"code": "not_found", "message": "nope"}})
		}
	}))
	defer srv.Close()

	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_tr_x", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	sent, err := c.SendSignInCode(ctx, foxlogin.SendSignInCodeInput{Email: "a@b.com"})
	if err != nil {
		t.Fatal(err)
	}
	if sent.Status != "code_sent" {
		t.Fatalf("status = %q", sent.Status)
	}

	if _, err := c.SignInWithCode(ctx, foxlogin.SignInWithCodeInput{Email: "a@b.com", Code: "123456"}); err != nil {
		t.Fatal(err)
	}
	if token, err := c.GetToken(ctx); err != nil || token != "at7" {
		t.Fatalf("token = %q, err = %v", token, err)
	}

	reset, err := c.StartPasswordReset(ctx, foxlogin.StartPasswordResetInput{Email: "a@b.com"})
	if err != nil {
		t.Fatal(err)
	}
	if reset.Status != "code_sent" {
		t.Fatalf("status = %q", reset.Status)
	}

	if _, err := c.ConfirmPasswordReset(ctx, foxlogin.ConfirmPasswordResetInput{Email: "a@b.com", Code: "654321", Password: "new-password"}); err != nil {
		t.Fatal(err)
	}
	if token, err := c.GetToken(ctx); err != nil || token != "at8" {
		t.Fatalf("token = %q, err = %v", token, err)
	}

	want := []string{
		"/v1/client/sign_in/email_code",
		"/v1/client/sign_in/email_code/verify",
		"/v1/client/password_reset",
		"/v1/client/password_reset/confirm",
	}
	if len(paths) != len(want) {
		t.Fatalf("paths = %v", paths)
	}
	for i := range want {
		if paths[i] != want[i] {
			t.Fatalf("paths = %v", paths)
		}
	}
}

func TestMfaRequiredIsReturnedNothingStoredAndVerifyMfaFinishesSignIn(t *testing.T) {
	var lastMfaBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/client/sign_in":
			writeJSON(w, 200, map[string]any{"status": "mfa_required", "mfa_token": "mfa_abc"})
		case "/v1/client/sign_in/mfa":
			_ = json.NewDecoder(r.Body).Decode(&lastMfaBody)
			if lastMfaBody["mfa_token"] == "mfa_abc" && lastMfaBody["code"] == "123456" {
				writeJSON(w, 200, map[string]any{
					"user": testUser(), "session_id": "ses_1", "access_token": "at9", "refresh_token": "rt9",
					"token_type": "Bearer", "expires_in": 600,
				})
			} else {
				writeJSON(w, 200, map[string]any{})
			}
		default:
			writeJSON(w, 404, map[string]any{"error": map[string]any{"code": "not_found", "message": "nope"}})
		}
	}))
	defer srv.Close()

	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	result, err := c.SignIn(ctx, foxlogin.SignInInput{Email: "a@b.com", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if !result.MFARequired || result.MFAToken != "mfa_abc" {
		t.Fatalf("result = %+v", result)
	}
	if c.State().SignedIn {
		t.Fatal("expected signed out")
	}

	user, err := c.VerifyMfa(ctx, foxlogin.VerifyMfaInput{MFAToken: result.MFAToken, Code: "123456"})
	if err != nil {
		t.Fatal(err)
	}
	if user.ID != "usr_eu_1" {
		t.Fatalf("user.ID = %q", user.ID)
	}
	if token, err := c.GetToken(ctx); err != nil || token != "at9" {
		t.Fatalf("token = %q, err = %v", token, err)
	}
}

func TestGoogleStartURLCodeExchangeCountryStepAndAppConfig(t *testing.T) {
	var bodies []map[string]any
	var methods, headers []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == foxlogin.DiscoveryPath { // a server without discovery: the built-ins
			http.NotFound(w, r)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		methods = append(methods, r.Method)
		headers = append(headers, r.Header.Get("X-Fox-Publishable-Key"))
		tokens := func(n int) map[string]any {
			return map[string]any{"session_id": "ses_1", "access_token": fmt.Sprintf("at%d", n), "refresh_token": fmt.Sprintf("rt%d", n), "token_type": "Bearer", "expires_in": 600}
		}
		switch r.URL.Path {
		case "/v1/client/oauth/token":
			if body["code"] != "fx1" {
				writeJSON(w, 400, map[string]any{"error": map[string]any{"code": "invalid_code", "message": "bad"}})
				return
			}
			out := tokens(7)
			out["user"] = testUser()
			writeJSON(w, 200, out)
		case "/v1/client/oauth/complete":
			u := testUser()
			u.Country = "TR"
			u.Profile = map[string]any{"username": "ayse"}
			out := tokens(8)
			out["user"] = u
			writeJSON(w, 200, out)
		case "/v1/client/app":
			writeJSON(w, 200, map[string]any{
				"id": "app_1", "name": "A", "region": "EU",
				"sign_in":             map[string]any{"password": true, "email_code": false},
				"providers":           map[string]any{"google": map[string]any{"enabled": true}},
				"user_fields":         map[string]any{"fields": map[string]any{"username": map[string]any{"mode": "required", "editable": true}}, "custom": []any{map[string]any{"key": "plan", "label": "Plan", "type": "select", "mode": "optional", "editable": true, "options": []string{"free", "pro"}}}},
				"country_restriction": map[string]any{"mode": "all", "countries": []string{}},
			})
		default:
			writeJSON(w, 404, map[string]any{"error": map[string]any{"code": "not_found", "message": "nope"}})
		}
	}))
	defer srv.Close()

	eu, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x"})
	raw := eu.GoogleSignInURL(foxlogin.GoogleSignInURLInput{RedirectURI: "https://a.example/cb", State: "s1", Country: "TR"})
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := u.Scheme + "://" + u.Host + u.Path; got != "https://eu.auth.foxlogin.app/v1/oauth/google/start" {
		t.Fatalf("start URL = %q", got)
	}
	q := u.Query()
	if q.Get("publishable_key") != "pk_live_eu_x" || q.Get("redirect_uri") != "https://a.example/cb" || q.Get("state") != "s1" || q.Get("country") != "TR" {
		t.Fatalf("query = %v", q)
	}
	if !strings.Contains(eu.GoogleSignInURL(foxlogin.GoogleSignInURLInput{RedirectURI: "https://a.example/cb"}), "state=") {
		t.Fatal("state is always sent")
	}

	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	res, err := c.ExchangeGoogleCode(ctx, "fx1")
	if err != nil || res.User == nil || res.MFARequired {
		t.Fatalf("exchange = %+v, err = %v", res, err)
	}
	if token, _ := c.GetToken(ctx); token != "at7" {
		t.Fatalf("token = %q", token)
	}
	done, err := c.CompleteGoogleSignUp(ctx, foxlogin.CompleteGoogleSignUpInput{Ticket: "fxc_1", Country: "TR"})
	if err != nil || done.User.Country != "TR" || done.User.Profile["username"] != "ayse" {
		t.Fatalf("complete = %+v, err = %v", done, err)
	}
	if bodies[1]["ticket"] != "fxc_1" || bodies[1]["country"] != "TR" {
		t.Fatalf("complete body = %v", bodies[1])
	}

	app, err := c.GetAppConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if methods[2] != http.MethodGet || headers[2] != "pk_live_eu_x" {
		t.Fatalf("app config request = %s %q", methods[2], headers[2])
	}
	if app.SignIn.EmailCode || !app.Providers.Google.Enabled || app.UserFields.Fields["username"].Mode != "required" || app.UserFields.Custom[0].Options[1] != "pro" {
		t.Fatalf("app = %+v", app)
	}
}

func TestSignUpSendsProfileAndFieldErrorsExposeDetails(t *testing.T) {
	var profiles []any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/client/sign_up" {
			writeJSON(w, 404, map[string]any{"error": map[string]any{"code": "not_found", "message": "nope"}})
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		profiles = append(profiles, body["profile"])
		if p, _ := body["profile"].(map[string]any); p != nil && p["username"] == "ayse" {
			writeJSON(w, 202, map[string]any{"status": "verification_sent"})
			return
		}
		writeJSON(w, 409, map[string]any{"error": map[string]any{"code": "field_taken", "message": "Taken", "details": map[string]any{"field": "username"}}})
	}))
	defer srv.Close()

	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: srv.URL, RegionHosts: map[string]string{"tr": srv.URL + "/"}})
	ctx := context.Background()
	if _, err := c.SignUp(ctx, foxlogin.SignUpInput{Email: "a@b.com", Password: "pw", Country: "TR", Profile: map[string]any{"username": "ayse", "plan": "pro"}}); err != nil {
		t.Fatal(err)
	}
	if p := profiles[0].(map[string]any); p["plan"] != "pro" {
		t.Fatalf("profile = %v", p)
	}
	_, err := c.SignUp(ctx, foxlogin.SignUpInput{Email: "b@b.com", Password: "pw", Country: "TR", Profile: map[string]any{"username": "taken"}})
	var fe *foxlogin.Error
	if !errors.As(err, &fe) || fe.Status != 409 || fe.Code != "field_taken" || fe.Details["field"] != "username" {
		t.Fatalf("err = %#v", err)
	}
}

func TestProfileReadAndUpdateWithTheAccessToken(t *testing.T) {
	var lastMethod, lastAuth string
	var lastBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/client/sign_in":
			writeJSON(w, 200, map[string]any{
				"user": testUser(), "session_id": "ses_1", "access_token": "at1", "refresh_token": "rt1",
				"token_type": "Bearer", "expires_in": 600,
			})
		case "/v1/client/profile":
			lastMethod, lastAuth = r.Method, r.Header.Get("Authorization")
			u := testUser()
			if r.Method == http.MethodPatch {
				lastBody = nil
				_ = json.NewDecoder(r.Body).Decode(&lastBody)
				name, _ := lastBody["name"].(string)
				u.Name = &name
				u.Profile, _ = lastBody["profile"].(map[string]any)
			} else {
				u.Profile = map[string]any{"username": "a"}
			}
			writeJSON(w, 200, u)
		default:
			writeJSON(w, 404, map[string]any{"error": map[string]any{"code": "not_found", "message": "nope"}})
		}
	}))
	defer srv.Close()

	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: srv.URL})
	ctx := context.Background()
	var fe *foxlogin.Error
	if _, err := c.GetProfile(ctx); !errors.As(err, &fe) || fe.Code != "signed_out" || fe.Status != 401 {
		t.Fatalf("err = %#v", err)
	}
	if _, err := c.SignIn(ctx, foxlogin.SignInInput{Email: "a@b.com", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	me, err := c.GetProfile(ctx)
	if err != nil || me.Profile["username"] != "a" {
		t.Fatalf("profile = %+v, err = %v", me, err)
	}
	var changes int
	c.OnChange(func(foxlogin.AuthState) { changes++ })
	name := "Ece"
	u, err := c.UpdateProfile(ctx, foxlogin.UpdateProfileInput{Name: &name, Profile: map[string]any{"username": "ece"}})
	if err != nil || u.Name == nil || *u.Name != "Ece" {
		t.Fatalf("update = %+v, err = %v", u, err)
	}
	if got := c.State().User.Profile["username"]; got != "ece" {
		t.Fatalf("stored profile username = %v", got)
	}
	if lastMethod != http.MethodPatch || lastAuth != "Bearer at1" || lastBody["name"] != "Ece" {
		t.Fatalf("request = %s %q %v", lastMethod, lastAuth, lastBody)
	}
	if changes != 1 {
		t.Fatalf("listener calls = %d", changes)
	}
}

// regionTransport answers every request in-process and records "host/path", so the test can
// see which region each call went to.
type regionTransport struct {
	mu      sync.Mutex
	calls   []string
	handler http.HandlerFunc
}

func (rt *regionTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	rt.calls = append(rt.calls, r.URL.Host+r.URL.Path)
	rt.mu.Unlock()
	// Shape the client request like a server-side one.
	r.Host = r.URL.Host
	if r.Body == nil {
		r.Body = http.NoBody
	}
	rec := httptest.NewRecorder()
	rt.handler(rec, r)
	return rec.Result(), nil
}

func (rt *regionTransport) called(hostPath string) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for _, c := range rt.calls {
		if c == hostPath {
			return true
		}
	}
	return false
}

func multiRegionTransport(countries map[string]string) *regionTransport {
	trUser := testUser()
	trUser.ID, trUser.Region, trUser.Country = "usr_tr_1", "TR", "TR"
	session := func(n int) map[string]any {
		return map[string]any{"user": trUser, "session_id": "ses_1", "access_token": fmt.Sprintf("at%d", n), "refresh_token": fmt.Sprintf("rt%d", n), "token_type": "Bearer", "expires_in": 600}
	}
	return &regionTransport{handler: func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		atTR := strings.HasPrefix(r.Host, "tr.")
		switch r.URL.Path {
		case "/v1/client/app":
			writeJSON(w, 200, map[string]any{"regions": map[string]any{
				"hosts":     map[string]string{"EU": "https://eu.auth.foxlogin.app", "TR": "https://tr.auth.foxlogin.app/"},
				"countries": countries, "default": "EU",
			}})
		case "/v1/client/sign_up":
			if atTR {
				writeJSON(w, 202, map[string]any{"status": "verification_sent"})
			} else {
				writeJSON(w, 409, map[string]any{"error": map[string]any{"code": "wrong_region", "message": "x", "details": map[string]any{"region": "TR", "host": "https://tr.auth.foxlogin.app"}}})
			}
		case "/v1/client/sign_up/verify", "/v1/client/sign_in":
			if atTR {
				writeJSON(w, 200, session(3))
			} else {
				writeJSON(w, 401, map[string]any{"error": map[string]any{"code": "invalid_credentials", "message": "x"}})
			}
		case "/v1/client/locate":
			email, _ := body["email"].(string)
			if strings.HasSuffix(email, ".tr") {
				writeJSON(w, 200, map[string]any{"region": "TR", "host": "https://tr.auth.foxlogin.app"})
			} else {
				writeJSON(w, 200, map[string]any{"region": "EU", "host": "https://eu.auth.foxlogin.app"})
			}
		case "/v1/client/token":
			writeJSON(w, 200, session(4))
		case "/v1/client/sign_out":
			w.WriteHeader(204)
		default:
			writeJSON(w, 404, map[string]any{"error": map[string]any{"code": "not_found", "message": "x"}})
		}
	}}
}

func TestMultiRegionSignUpGoesToTheCountrysRegionSignInToTheAddresssRegion(t *testing.T) {
	rt := multiRegionTransport(map[string]string{"TR": "TR"})
	opts := foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: &http.Client{Transport: rt}}
	c, _ := foxlogin.NewClient(opts)
	ctx := context.Background()

	if r := c.RegionForCountry(ctx, "tr"); r != "TR" {
		t.Fatalf("RegionForCountry(tr) = %q", r)
	}
	if r := c.RegionForCountry(ctx, "DE"); r != "EU" {
		t.Fatalf("RegionForCountry(DE) = %q", r)
	}
	if _, err := c.SignUp(ctx, foxlogin.SignUpInput{Email: "ayse@anka.com.tr", Password: "correct horse battery", Country: "tr"}); err != nil {
		t.Fatal(err)
	}
	if !rt.called("tr.auth.foxlogin.app/v1/client/sign_up") || rt.called("eu.auth.foxlogin.app/v1/client/sign_up") {
		t.Fatalf("sign-up calls = %v", rt.calls)
	}
	res, err := c.VerifySignUp(ctx, foxlogin.VerifySignUpInput{Email: "ayse@anka.com.tr", Code: "123456"})
	if err != nil || res.User.Region != "TR" {
		t.Fatalf("verify = %+v, err = %v", res, err)
	}
	if rt.called("eu.auth.foxlogin.app/v1/client/locate") {
		t.Fatal("the sign-up host should be remembered for the address")
	}
	if _, err := c.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if !rt.called("tr.auth.foxlogin.app/v1/client/token") {
		t.Fatalf("refresh not at the session's region: %v", rt.calls)
	}
	if err := c.SignOut(ctx); err != nil {
		t.Fatal(err)
	}
	if !rt.called("tr.auth.foxlogin.app/v1/client/sign_out") {
		t.Fatalf("sign-out not at the session's region: %v", rt.calls)
	}

	fresh, _ := foxlogin.NewClient(opts)
	in, err := fresh.SignIn(ctx, foxlogin.SignInInput{Email: "ayse@anka.com.tr", Password: "correct horse battery"})
	if err != nil || in.User.ID != "usr_tr_1" {
		t.Fatalf("sign-in = %+v, err = %v", in, err)
	}
	if !rt.called("eu.auth.foxlogin.app/v1/client/locate") {
		t.Fatalf("sign-in did not locate the address: %v", rt.calls)
	}

	var fe *foxlogin.Error
	_, err = fresh.SignUp(ctx, foxlogin.SignUpInput{Email: "not-an-email", Password: "xxxxxxxxxx", Country: "DE"})
	if !errors.As(err, &fe) || fe.Code != "invalid_email" || fe.Status != 0 || fe.Details["field"] != "email" {
		t.Fatalf("err = %#v", err)
	}
	_, err = fresh.SignUp(ctx, foxlogin.SignUpInput{Email: "a@b.co", Password: "xxxxxxxxxx", Country: "DE", Profile: map[string]any{"phone": "0532 123"}})
	if !errors.As(err, &fe) || fe.Code != "invalid_field" || fe.Details["field"] != "phone" {
		t.Fatalf("err = %#v", err)
	}
}

func TestSignUpRetriesOnceAtTheHostNamedByWrongRegion(t *testing.T) {
	rt := multiRegionTransport(map[string]string{}) // the map sends TR to the default (EU)
	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: &http.Client{Transport: rt}})
	ctx := context.Background()
	if _, err := c.SignUp(ctx, foxlogin.SignUpInput{Email: "ayse@anka.com.tr", Password: "correct horse battery", Country: "TR"}); err != nil {
		t.Fatal(err)
	}
	if !rt.called("eu.auth.foxlogin.app/v1/client/sign_up") || !rt.called("tr.auth.foxlogin.app/v1/client/sign_up") {
		t.Fatalf("calls = %v", rt.calls)
	}
	if _, err := c.VerifySignUp(ctx, foxlogin.VerifySignUpInput{Email: "ayse@anka.com.tr", Code: "123456"}); err != nil {
		t.Fatal(err)
	}
	if !rt.called("tr.auth.foxlogin.app/v1/client/sign_up/verify") {
		t.Fatalf("verify not at the sign-up host: %v", rt.calls)
	}

	// A region host override wins over the host the server names.
	rt2 := multiRegionTransport(map[string]string{})
	o, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: &http.Client{Transport: rt2}, RegionHosts: map[string]string{"tr": "https://local-tr.test/"}})
	if _, err := o.SignUp(ctx, foxlogin.SignUpInput{Email: "b@anka.com.tr", Password: "correct horse battery", Country: "TR"}); err == nil {
		t.Fatal("expected the override host (not tr.) to answer wrong_region")
	}
	if !rt2.called("local-tr.test/v1/client/sign_up") {
		t.Fatalf("calls = %v", rt2.calls)
	}
}

func TestCheckAvailabilityAndGoogleCodeAtItsRegion(t *testing.T) {
	rt := multiRegionTransport(map[string]string{"TR": "TR"})
	inner := rt.handler
	var checkBody map[string]any
	rt.handler = func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/client/check":
			_ = json.NewDecoder(r.Body).Decode(&checkBody)
			writeJSON(w, 200, map[string]any{"field": "phone", "value": "+905321234567", "available": true})
		case "/v1/client/oauth/token":
			r.URL.Path = "/v1/client/sign_in" // same answer: TR session at tr., 401 elsewhere
			inner(w, r)
		default:
			inner(w, r)
		}
	}
	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: &http.Client{Transport: rt}})
	ctx := context.Background()
	a, err := c.CheckAvailability(ctx, foxlogin.CheckAvailabilityInput{Field: "phone", Value: "+90 532 123 45 67"})
	if err != nil || !a.Available || a.Value != "+905321234567" || checkBody["field"] != "phone" {
		t.Fatalf("check = %+v, body = %v, err = %v", a, checkBody, err)
	}
	if !rt.called("eu.auth.foxlogin.app/v1/client/check") {
		t.Fatalf("calls = %v", rt.calls)
	}
	res, err := c.ExchangeGoogleCodeInRegion(ctx, "fx1", "tr")
	if err != nil || res.User.Region != "TR" {
		t.Fatalf("exchange = %+v, err = %v", res, err)
	}
	if !rt.called("tr.auth.foxlogin.app/v1/client/oauth/token") {
		t.Fatalf("calls = %v", rt.calls)
	}
}

func TestValidators(t *testing.T) {
	cases := []struct {
		got, want bool
		what      string
	}{
		{foxlogin.IsValidEmail("ayse@anka.com.tr"), true, "ayse@anka.com.tr"},
		{foxlogin.IsValidEmail("ayse@anka"), false, "ayse@anka"},
		{foxlogin.IsValidEmail("a b@c.de"), false, "a b@c.de"},
		{foxlogin.IsValidEmail("a@b..co"), false, "a@b..co"},
		{foxlogin.IsValidPhone("05321234567"), false, "phone without + and country code"},
		{foxlogin.IsValidPhone("+1 415 555 2671"), true, "+1 415 555 2671"},
		{foxlogin.IsValidUsername("ece_k"), true, "ece_k"},
		{foxlogin.IsValidUsername("ec"), false, "ec"},
		{foxlogin.IsValidUsername("a@b"), false, "a@b"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: got %v, want %v", c.what, c.got, c.want)
		}
	}
	if p, ok := foxlogin.NormalizePhone("+90 (532) 123-45-67"); !ok || p != "+905321234567" {
		t.Errorf("NormalizePhone = %q, %v", p, ok)
	}
}

func session(n int, u foxlogin.User) map[string]any {
	return map[string]any{"user": u, "session_id": "ses_1", "access_token": fmt.Sprintf("at%d", n), "refresh_token": fmt.Sprintf("rt%d", n), "token_type": "Bearer", "expires_in": 600}
}

func TestTwoFactorRequiredByTheApplicationSetupAndEnableFinishTheSignIn(t *testing.T) {
	var mu sync.Mutex
	var disableAuth, disableKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/v1/client/sign_in":
			writeJSON(w, 200, map[string]any{"status": "mfa_setup_required", "mfa_token": "mfa_s1"})
		case "/v1/client/mfa/totp/setup":
			status := 401
			if body["mfa_token"] == "mfa_s1" {
				status = 200
			}
			writeJSON(w, status, map[string]any{"secret": "ABC", "otpauth_url": "otpauth://totp/x"})
		case "/v1/client/mfa/totp/enable":
			if body["mfa_token"] == "mfa_s1" && body["code"] == "123456" {
				out := session(9, testUser())
				out["recovery_codes"] = []string{}
				writeJSON(w, 200, out)
			} else {
				writeJSON(w, 200, map[string]any{})
			}
		case "/v1/client/mfa/totp/disable":
			mu.Lock()
			disableAuth, disableKey = r.Header.Get("Authorization"), r.Header.Get("X-Fox-Publishable-Key")
			mu.Unlock()
			if body["code"] != "654321" {
				writeJSON(w, 400, map[string]any{"error": map[string]any{"code": "invalid_code", "message": "x"}})
				return
			}
			w.WriteHeader(204)
		default:
			writeJSON(w, 404, map[string]any{"error": map[string]any{"code": "not_found", "message": "x"}})
		}
	}))
	defer srv.Close()

	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: srv.URL})
	ctx := context.Background()

	var fe *foxlogin.Error
	if _, err := c.SetupTotp(ctx, foxlogin.SetupTotpInput{}); !errors.As(err, &fe) || fe.Code != "signed_out" || fe.Status != 401 {
		t.Fatalf("signed-out setup err = %#v", err)
	}

	r, err := c.SignIn(ctx, foxlogin.SignInInput{Email: "a@b.com", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != "mfa_setup_required" || !r.MFASetupRequired || r.MFARequired || r.MFAToken != "mfa_s1" || r.User != nil {
		t.Fatalf("sign-in = %+v", r)
	}
	if c.State().SignedIn {
		t.Fatal("nothing should be stored before 2FA is set up")
	}
	setup, err := c.SetupTotp(ctx, foxlogin.SetupTotpInput{MFAToken: "mfa_s1"})
	if err != nil || setup.Secret != "ABC" || setup.OtpauthURL != "otpauth://totp/x" {
		t.Fatalf("setup = %+v, err = %v", setup, err)
	}
	done, err := c.EnableTotp(ctx, foxlogin.EnableTotpInput{Code: "123456", MFAToken: "mfa_s1"})
	if err != nil {
		t.Fatal(err)
	}
	if done.RecoveryCodes == nil || len(done.RecoveryCodes) != 0 || done.User == nil || done.User.ID != "usr_eu_1" {
		t.Fatalf("enable = %+v", done)
	}
	if token, _ := c.GetToken(ctx); token != "at9" {
		t.Fatalf("token = %q", token)
	}

	// Signed in: the same calls use the access token.
	if err := c.DisableTotp(ctx, foxlogin.DisableTotpInput{Code: "654321"}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if disableAuth != "Bearer at9" || disableKey != "pk_live_eu_x" {
		t.Fatalf("disable headers = %q %q", disableAuth, disableKey)
	}
}

func TestGoogleProfileRequiredCarriesTheFieldsAndCompleteSendsThem(t *testing.T) {
	var completeBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path != "/v1/client/oauth/complete" {
			writeJSON(w, 404, map[string]any{"error": map[string]any{"code": "not_found", "message": "x"}})
			return
		}
		completeBody = body
		profile, _ := body["profile"].(map[string]any)
		if profile["username"] != "ada" {
			writeJSON(w, 400, map[string]any{"error": map[string]any{"code": "missing_field", "message": "x", "details": map[string]any{"field": "username"}}})
			return
		}
		u := testUser()
		u.Profile = map[string]any{"username": "ada"}
		writeJSON(w, 200, session(5, u))
	}))
	defer srv.Close()

	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: srv.URL})
	ctx := context.Background()

	if r, err := c.HandleGoogleRedirect(ctx, url.Values{"state": {"s1"}}, "s1"); r != nil || err != nil {
		t.Fatalf("not a Fox Login return: %+v, %v", r, err)
	}
	u, _ := url.Parse("https://a.example/cb?fox_status=profile_required&fox_ticket=fxc_2&fox_fields=username,phone&fox_country=DE&state=s1")
	var fe *foxlogin.Error
	if _, err := c.HandleGoogleRedirect(ctx, u.Query(), "other"); !errors.As(err, &fe) || fe.Code != "invalid_state" {
		t.Fatalf("state mismatch err = %#v", err)
	}
	r, err := c.HandleGoogleRedirect(ctx, u.Query(), "s1")
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != "profile_required" || r.Ticket != "fxc_2" || strings.Join(r.Fields, ",") != "username,phone" || r.Country != "DE" {
		t.Fatalf("redirect = %+v", r)
	}
	cr, _ := c.HandleGoogleRedirect(ctx, url.Values{"fox_status": {"country_required"}, "fox_ticket": {"fxc_3"}, "state": {"s1"}}, "s1")
	if cr.Status != "country_required" || cr.Ticket != "fxc_3" || cr.Country != "" {
		t.Fatalf("country_required = %+v", cr)
	}
	if _, err := c.HandleGoogleRedirect(ctx, url.Values{"fox_error": {"access_denied"}}, ""); !errors.As(err, &fe) || fe.Code != "access_denied" || fe.Retryable {
		t.Fatalf("fox_error err = %#v", err)
	}

	_, err = c.CompleteGoogleSignUp(ctx, foxlogin.CompleteGoogleSignUpInput{Ticket: "fxc_2", Profile: map[string]any{"username": "ada", "phone": "0532"}})
	if !errors.As(err, &fe) || fe.Code != "invalid_field" || fe.Status != 0 || fe.Details["field"] != "phone" {
		t.Fatalf("bad phone err = %#v", err)
	}
	if completeBody != nil {
		t.Fatal("a bad phone should not be sent")
	}
	s, err := c.CompleteGoogleSignUp(ctx, foxlogin.CompleteGoogleSignUpInput{Ticket: "fxc_2", Profile: map[string]any{"username": "ada", "phone": "+905321112233"}})
	if err != nil || s.Status != "signed_in" || s.User.Profile["username"] != "ada" {
		t.Fatalf("complete = %+v, err = %v", s, err)
	}
	if _, has := completeBody["country"]; has || completeBody["ticket"] != "fxc_2" {
		t.Fatalf("complete body = %v (country is optional and left out when empty)", completeBody)
	}
}

func TestCheckIPReadsTheIPCountryDecision(t *testing.T) {
	var method, key string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/client/ip" {
			writeJSON(w, 404, map[string]any{"error": map[string]any{"code": "not_found", "message": "x"}})
			return
		}
		method, key = r.Method, r.Header.Get("X-Fox-Publishable-Key")
		writeJSON(w, 200, map[string]any{"country": "US", "sign_up_allowed": false, "sign_in_allowed": true, "ip_check": true})
	}))
	defer srv.Close()

	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: srv.URL})
	ip, err := c.CheckIP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if *ip != (foxlogin.IPCheckResult{Country: "US", SignUpAllowed: false, SignInAllowed: true, IPCheck: true}) {
		t.Fatalf("ip = %+v", ip)
	}
	if method != http.MethodGet || key != "pk_live_eu_x" {
		t.Fatalf("request = %s %q", method, key)
	}
}

func TestSmsSignInLocatesByPhoneSendsAndVerifies(t *testing.T) {
	rt := multiRegionTransport(map[string]string{"TR": "TR"})
	inner := rt.handler
	var locateBody, sendBody map[string]any
	locates := 0
	rt.handler = func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		switch r.URL.Path {
		case "/v1/client/locate":
			_ = json.NewDecoder(r.Body).Decode(&body)
			locates++
			locateBody = body
			if body["phone"] == "+905321234567" {
				writeJSON(w, 200, map[string]any{"region": "TR", "host": "https://tr.auth.foxlogin.app"})
			} else {
				writeJSON(w, 200, map[string]any{"region": "EU", "host": "https://eu.auth.foxlogin.app"})
			}
		case "/v1/client/sign_in/sms":
			_ = json.NewDecoder(r.Body).Decode(&body)
			sendBody = body
			writeJSON(w, 202, map[string]any{"status": "code_sent"})
		case "/v1/client/sign_in/sms/verify":
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["code"] != "123456" || !strings.HasPrefix(r.Host, "tr.") {
				writeJSON(w, 400, map[string]any{"error": map[string]any{"code": "invalid_code", "message": "x"}})
				return
			}
			u := testUser()
			u.Region = "TR"
			writeJSON(w, 200, session(3, u))
		default:
			inner(w, r)
		}
	}
	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: &http.Client{Transport: rt}})
	ctx := context.Background()

	var fe *foxlogin.Error
	if _, err := c.SendSmsCode(ctx, foxlogin.SendSmsCodeInput{Phone: "0532"}); !errors.As(err, &fe) || fe.Code != "invalid_field" || fe.Details["field"] != "phone" {
		t.Fatalf("bad phone err = %#v", err)
	}
	if locates != 0 {
		t.Fatal("a bad phone should not be sent")
	}
	sent, err := c.SendSmsCode(ctx, foxlogin.SendSmsCodeInput{Phone: "+90 532 123 45 67"})
	if err != nil || sent.Status != "code_sent" {
		t.Fatalf("send = %+v, err = %v", sent, err)
	}
	if locateBody["phone"] != "+905321234567" || sendBody["phone"] != "+905321234567" {
		t.Fatalf("locate body = %v, send body = %v", locateBody, sendBody)
	}
	if !rt.called("eu.auth.foxlogin.app/v1/client/locate") || !rt.called("tr.auth.foxlogin.app/v1/client/sign_in/sms") {
		t.Fatalf("calls = %v", rt.calls)
	}
	r, err := c.SignInWithSms(ctx, foxlogin.SignInWithSmsInput{Phone: "+905321234567", Code: "123456"})
	if err != nil || r.Status != "signed_in" {
		t.Fatalf("sign-in = %+v, err = %v", r, err)
	}
	if locates != 1 {
		t.Fatalf("the phone's host should be cached; locates = %d", locates)
	}
	if token, _ := c.GetToken(ctx); token != "at3" {
		t.Fatalf("token = %q", token)
	}
}
