package foxlogin_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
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
	user, err := c.SignIn(ctx, foxlogin.SignInInput{Email: "a@b.com", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if user.ID != "usr_eu_1" {
		t.Fatalf("user.ID = %q", user.ID)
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
