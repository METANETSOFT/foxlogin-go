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

func TestNewAdminClientRejectsNonTenantKey(t *testing.T) {
	if _, err := foxlogin.NewAdminClient(foxlogin.AdminOptions{APIKey: "pk_live_eu_x"}); err == nil {
		t.Fatal("expected an error for a non fk_ API key")
	}
}
