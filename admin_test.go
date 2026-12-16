package foxlogin_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	foxlogin "github.com/METANETSOFT/foxlogin-go"
)

func TestAdminSendsAPIKeyAndMaps409(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/applications/app_1/users" {
			writeJSON(w, 404, nil)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		var body struct {
			Email string `json:"email"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.Email == "dup@b.com" {
			writeJSON(w, 409, map[string]any{"error": map[string]any{
				"code": "email_exists", "message": "exists", "details": map[string]any{"user_id": "usr_eu_9"},
			}})
			return
		}
		writeJSON(w, 201, testUser())
	}))
	defer srv.Close()

	admin, err := foxlogin.NewAdminClient(foxlogin.AdminOptions{APIKey: "fk_live_x", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	user, err := admin.Users.Create(ctx, "app_1", foxlogin.CreateUserInput{Email: "a@b.com", Country: "DE"})
	if err != nil {
		t.Fatal(err)
	}
	if user.ID != "usr_eu_1" {
		t.Fatalf("user.ID = %q", user.ID)
	}
	if gotAuth != "Bearer fk_live_x" {
		t.Fatalf("Authorization = %q", gotAuth)
	}

	_, err = admin.Users.Create(ctx, "app_1", foxlogin.CreateUserInput{Email: "dup@b.com", Country: "DE"})
	if err == nil {
		t.Fatal("expected an error")
	}
	var fe *foxlogin.Error
	if !errors.As(err, &fe) {
		t.Fatalf("expected *foxlogin.Error, got %T", err)
	}
	if fe.Code != "email_exists" {
		t.Fatalf("code = %q", fe.Code)
	}
	if fe.Details["user_id"] != "usr_eu_9" {
		t.Fatalf("details.user_id = %v", fe.Details["user_id"])
	}
}

// Guests are ordinary username accounts the tenant's server creates: username, password and
// country only, no email or phone.
func TestAdminCreatesUsernameOnlyUser(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/applications/app_1/users" {
			writeJSON(w, 404, nil)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		writeJSON(w, 201, testUser())
	}))
	defer srv.Close()

	admin, err := foxlogin.NewAdminClient(foxlogin.AdminOptions{APIKey: "sk_live_x", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Users.Create(context.Background(), "app_1", foxlogin.CreateUserInput{
		Username: "player_42", Password: "s3cret-pw", Country: "TR",
	}); err != nil {
		t.Fatal(err)
	}
	if body["username"] != "player_42" || body["password"] != "s3cret-pw" || body["country"] != "TR" {
		t.Fatalf("body = %v", body)
	}
	for _, k := range []string{"email", "email_verified", "phone", "phone_verified"} {
		if _, ok := body[k]; ok {
			t.Fatalf("body has %q: %v", k, body)
		}
	}
}

func TestAdminAcceptsSecretKeyAsBearer(t *testing.T) {
	var gotAuth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/applications/app_1/users/usr_eu_1" {
			writeJSON(w, 404, nil)
			return
		}
		gotAuth = append(gotAuth, r.Header.Get("Authorization"))
		writeJSON(w, 200, testUser())
	}))
	defer srv.Close()

	ctx := context.Background()
	for _, opts := range []foxlogin.AdminOptions{
		{APIKey: "sk_live_eu_x", BaseURL: srv.URL},
		{SecretKey: "sk_live_eu_y", BaseURL: srv.URL},
	} {
		admin, err := foxlogin.NewAdminClient(opts)
		if err != nil {
			t.Fatal(err)
		}
		user, err := admin.Users.Get(ctx, "app_1", "usr_eu_1")
		if err != nil {
			t.Fatal(err)
		}
		if user.ID != "usr_eu_1" {
			t.Fatalf("user.ID = %q", user.ID)
		}
	}
	if len(gotAuth) != 2 || gotAuth[0] != "Bearer sk_live_eu_x" || gotAuth[1] != "Bearer sk_live_eu_y" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
}

func TestNewAdminClientRejectsOtherKeys(t *testing.T) {
	for _, opts := range []foxlogin.AdminOptions{
		{APIKey: "pk_live_eu_x"},
		{SecretKey: "pk_live_eu_x"},
		{},
	} {
		_, err := foxlogin.NewAdminClient(opts)
		var fe *foxlogin.Error
		if !errors.As(err, &fe) {
			t.Fatalf("%+v: expected *foxlogin.Error, got %v", opts, err)
		}
		if fe.Code != "invalid_api_key" {
			t.Fatalf("code = %q", fe.Code)
		}
		if fe.Message != "Use a secret key (sk_live_…) or an organization API key (fk_live_…)." {
			t.Fatalf("message = %q", fe.Message)
		}
	}
}
