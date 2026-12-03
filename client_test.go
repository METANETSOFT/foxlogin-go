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
		Email:         "a@b.com",
		EmailVerified: true,
		Name:          nil,
		Country:       "DE",
		Status:        "active",
		Labels:        map[string]string{},
		CreatedAt:     "2026-12-02T00:00:00Z",
		LastSignInAt:  nil,
	}
}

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
		paths = append(paths, r.URL.Path)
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
	if strings.Contains(eu.GoogleSignInURL(foxlogin.GoogleSignInURLInput{RedirectURI: "https://a.example/cb"}), "state=") {
		t.Fatal("state should be left out when empty")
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

	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: srv.URL})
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
