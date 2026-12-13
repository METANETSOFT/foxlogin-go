package foxlogin_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	foxlogin "github.com/METANETSOFT/foxlogin-go"
)

// contract011Server answers the client calls of contract 0.11 and records each body by path.
type contract011Server struct {
	mu       sync.Mutex
	bodies   map[string][]map[string]any
	username bool
}

func (s *contract011Server) handler(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	s.mu.Lock()
	s.bodies[r.URL.Path] = append(s.bodies[r.URL.Path], body)
	s.mu.Unlock()
	switch r.URL.Path {
	case "/v1/client/app":
		writeJSON(w, 200, map[string]any{"id": "app_1", "sign_in": map[string]any{"password": true, "email_code": false, "username": s.username}})
	case "/v1/client/locate":
		writeJSON(w, 200, map[string]any{"region": "EU", "host": "http://" + r.Host})
	case "/v1/client/sign_in":
		if body["identifier"] == "nobody" {
			writeJSON(w, 401, map[string]any{"error": map[string]any{"code": "invalid_credentials", "message": "x"}})
			return
		}
		writeJSON(w, 200, map[string]any{
			"user": testUser(), "session_id": "ses_1", "access_token": "at1", "refresh_token": "rt1",
			"token_type": "Bearer", "expires_in": 600,
		})
	default:
		writeJSON(w, 404, map[string]any{"error": map[string]any{"code": "not_found", "message": "x"}})
	}
}

func (s *contract011Server) calls(path string) []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bodies[path]
}

func newContract011(t *testing.T, username bool) (*contract011Server, *foxlogin.Client) {
	t.Helper()
	s := &contract011Server{bodies: map[string][]map[string]any{}, username: username}
	srv := httptest.NewServer(http.HandlerFunc(s.handler))
	t.Cleanup(srv.Close)
	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	return s, c
}

func TestSignInWithAUsernameLocatesTheUsernameAndSendsIdentifier(t *testing.T) {
	s, c := newContract011(t, true)
	ctx := context.Background()

	cfg, err := c.GetAppConfig(ctx)
	if err != nil || !cfg.SignIn.Username {
		t.Fatalf("sign_in.username not read: %+v, err = %v", cfg, err)
	}
	res, err := c.SignIn(ctx, foxlogin.SignInInput{Identifier: " Ece_K ", Password: "pw"})
	if err != nil || res.User == nil {
		t.Fatalf("sign-in = %+v, err = %v", res, err)
	}
	in := s.calls("/v1/client/sign_in")
	if len(in) != 1 || in[0]["identifier"] != "Ece_K" || in[0]["password"] != "pw" || in[0]["email"] != nil {
		t.Fatalf("sign-in body = %v", in)
	}
	loc := s.calls("/v1/client/locate")
	if len(loc) != 1 || loc[0]["username"] != "Ece_K" || len(loc[0]) != 1 {
		t.Fatalf("locate body = %v", loc)
	}

	// The username's host is cached (case ignored).
	if _, err := c.SignIn(ctx, foxlogin.SignInInput{Identifier: "ece_k", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	if n := len(s.calls("/v1/client/locate")); n != 1 {
		t.Fatalf("locate calls = %d, want 1", n)
	}

	// A wrong or unknown username answers like a wrong password.
	_, err = c.SignIn(ctx, foxlogin.SignInInput{Identifier: "nobody", Password: "pw"})
	var fe *foxlogin.Error
	if !errors.As(err, &fe) || fe.Status != 401 || fe.Code != "invalid_credentials" {
		t.Fatalf("err = %#v", err)
	}
}

func TestSignInIdentifierWithAnAtIsLocatedAsAnEmail(t *testing.T) {
	s, c := newContract011(t, true)
	if _, err := c.SignIn(context.Background(), foxlogin.SignInInput{Identifier: "a@b.com", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	loc := s.calls("/v1/client/locate")
	if len(loc) != 1 || loc[0]["email"] != "a@b.com" {
		t.Fatalf("locate body = %v", loc)
	}
	if in := s.calls("/v1/client/sign_in"); in[0]["identifier"] != "a@b.com" {
		t.Fatalf("sign-in body = %v", in)
	}
}

func TestSignInIdentifierWithoutUsernameSignInGoesToTheEntryHostWithoutLocate(t *testing.T) {
	s, c := newContract011(t, false)
	if _, err := c.SignIn(context.Background(), foxlogin.SignInInput{Identifier: "ece_k", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	if n := len(s.calls("/v1/client/locate")); n != 0 {
		t.Fatalf("locate calls = %d, want 0", n)
	}
	if in := s.calls("/v1/client/sign_in"); len(in) != 1 || in[0]["identifier"] != "ece_k" {
		t.Fatalf("sign-in body = %v", in)
	}
}

func TestSignInWithEmailStillSendsEmail(t *testing.T) {
	s, c := newContract011(t, true)
	if _, err := c.SignIn(context.Background(), foxlogin.SignInInput{Email: "a@b.com", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	in := s.calls("/v1/client/sign_in")
	if len(in) != 1 || in[0]["email"] != "a@b.com" || in[0]["identifier"] != nil {
		t.Fatalf("sign-in body = %v", in)
	}
}

func TestLocateByUsername(t *testing.T) {
	s, c := newContract011(t, true)
	ctx := context.Background()
	r, err := c.Locate(ctx, foxlogin.LocateInput{Username: "ece_k"})
	if err != nil || r.Region != "EU" || r.Host == "" {
		t.Fatalf("locate = %+v, err = %v", r, err)
	}
	if loc := s.calls("/v1/client/locate"); len(loc) != 1 || loc[0]["username"] != "ece_k" {
		t.Fatalf("locate body = %v", loc)
	}
	var fe *foxlogin.Error
	if _, err := c.Locate(ctx, foxlogin.LocateInput{Username: "x", Email: "a@b.com"}); !errors.As(err, &fe) || fe.Code != "invalid_request" {
		t.Fatalf("err = %#v", err)
	}
}

type adminCall struct {
	method, path, auth string
	body               map[string]any
	raw                string
}

func newAdmin011(t *testing.T, respond func(w http.ResponseWriter, c adminCall)) (*foxlogin.AdminClient, *[]adminCall) {
	t.Helper()
	var mu sync.Mutex
	var calls []adminCall
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/") {
			writeJSON(w, 404, nil)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		c := adminCall{method: r.Method, path: r.URL.Path, auth: r.Header.Get("Authorization"), raw: strings.TrimSpace(string(raw))}
		_ = json.Unmarshal([]byte(c.raw), &c.body)
		mu.Lock()
		calls = append(calls, c)
		mu.Unlock()
		respond(w, c)
	}))
	t.Cleanup(srv.Close)
	admin, err := foxlogin.NewAdminClient(foxlogin.AdminOptions{APIKey: "fk_live_x", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	return admin, &calls
}

func TestAdminTokensVerify(t *testing.T) {
	admin, calls := newAdmin011(t, func(w http.ResponseWriter, c adminCall) {
		if c.body["token"] == "bad" {
			writeJSON(w, 401, map[string]any{"error": map[string]any{"code": "invalid_token", "message": "x"}})
			return
		}
		writeJSON(w, 200, map[string]any{"valid": true, "alg": "ML-DSA-44", "claims": map[string]any{"sub": "usr_eu_1", "app": "app_1"}})
	})
	ctx := context.Background()
	v, err := admin.Tokens.Verify(ctx, "app_1", "tok")
	if err != nil {
		t.Fatal(err)
	}
	if !v.Valid || v.Alg != foxlogin.AlgMLDSA44 || v.Claims["sub"] != "usr_eu_1" {
		t.Fatalf("verify = %+v", v)
	}
	c := (*calls)[0]
	if c.method != "POST" || c.path != "/v1/applications/app_1/tokens/verify" || c.body["token"] != "tok" || c.auth != "Bearer fk_live_x" {
		t.Fatalf("call = %+v", c)
	}
	_, err = admin.Tokens.Verify(ctx, "app_1", "bad")
	var fe *foxlogin.Error
	if !errors.As(err, &fe) || fe.Status != 401 {
		t.Fatalf("err = %#v", err)
	}
}

func TestAdminCreateApplicationSendsTokenAlgOnlyWhenSet(t *testing.T) {
	admin, calls := newAdmin011(t, func(w http.ResponseWriter, c adminCall) {
		alg, _ := c.body["token_alg"].(string)
		writeJSON(w, 201, map[string]any{"id": "app_1", "name": "A", "region": "EU", "token_alg": alg})
	})
	ctx := context.Background()
	app, err := admin.Applications.Create(ctx, foxlogin.CreateApplicationInput{Name: "A", Region: "EU", TokenAlg: foxlogin.AlgMLDSA44})
	if err != nil || app.TokenAlg != "ML-DSA-44" {
		t.Fatalf("app = %+v, err = %v", app, err)
	}
	if _, err := admin.Applications.Create(ctx, foxlogin.CreateApplicationInput{Name: "B", Region: "EU"}); err != nil {
		t.Fatal(err)
	}
	if (*calls)[0].body["token_alg"] != "ML-DSA-44" || (*calls)[0].path != "/v1/applications" {
		t.Fatalf("first call = %+v", (*calls)[0])
	}
	if _, sent := (*calls)[1].body["token_alg"]; sent {
		t.Fatalf("token_alg sent when unset: %v", (*calls)[1].body)
	}
}

func TestAdminUpdateApplicationSignInUsername(t *testing.T) {
	admin, calls := newAdmin011(t, func(w http.ResponseWriter, c adminCall) {
		signIn, _ := c.body["sign_in"].(map[string]any)
		if signIn["username"] == true && c.path == "/v1/applications/app_off" {
			writeJSON(w, 400, map[string]any{"error": map[string]any{"code": "username_field_off", "message": "x"}})
			return
		}
		writeJSON(w, 200, map[string]any{"id": "app_1", "sign_in": map[string]any{"password": true, "username": true}})
	})
	ctx := context.Background()
	on := true
	app, err := admin.Applications.Update(ctx, "app_1", foxlogin.UpdateApplicationInput{SignIn: &foxlogin.UpdateApplicationSignIn{Username: &on}})
	if err != nil || app.SignIn["username"] != true {
		t.Fatalf("app = %+v, err = %v", app, err)
	}
	c := (*calls)[0]
	if c.method != "PATCH" || c.path != "/v1/applications/app_1" || c.raw != `{"sign_in":{"username":true}}` {
		t.Fatalf("call = %+v", c)
	}
	_, err = admin.Applications.Update(ctx, "app_off", foxlogin.UpdateApplicationInput{SignIn: &foxlogin.UpdateApplicationSignIn{Username: &on}})
	var fe *foxlogin.Error
	if !errors.As(err, &fe) || fe.Status != 400 || fe.Code != "username_field_off" {
		t.Fatalf("err = %#v", err)
	}
}

func TestAdminOrganizationClaimLink(t *testing.T) {
	var claimed atomic.Bool
	admin, calls := newAdmin011(t, func(w http.ResponseWriter, c adminCall) {
		if claimed.Load() {
			writeJSON(w, 409, map[string]any{"error": map[string]any{"code": "already_claimed", "message": "x"}})
			return
		}
		writeJSON(w, 200, map[string]any{"claim_url": "https://dashboard.foxlogin.app/claim/abc"})
	})
	ctx := context.Background()
	link, err := admin.Organization.ClaimLink(ctx)
	if err != nil || link.ClaimURL != "https://dashboard.foxlogin.app/claim/abc" {
		t.Fatalf("link = %+v, err = %v", link, err)
	}
	if c := (*calls)[0]; c.method != "POST" || c.path != "/v1/claim-link" || c.auth != "Bearer fk_live_x" {
		t.Fatalf("call = %+v", c)
	}
	claimed.Store(true)
	_, err = admin.Organization.ClaimLink(ctx)
	var fe *foxlogin.Error
	if !errors.As(err, &fe) || fe.Status != 409 || fe.Code != "already_claimed" {
		t.Fatalf("err = %#v", err)
	}
}
