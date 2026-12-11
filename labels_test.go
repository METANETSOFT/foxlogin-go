package foxlogin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	foxlogin "github.com/METANETSOFT/foxlogin-go"
)

const (
	listLabels  = `{"store":"kadikoy","roles":["owner","staff"],"none":[]}`
	plainLabels = `{"store":"kadikoy"}`
)

func userJSON(labels string) string {
	return `{"id":"usr_eu_1","region":"EU","email":"a@b.com","email_verified":true,"name":null,"country":"DE","status":"active","labels":` + labels + `,"created_at":"2026-12-02T00:00:00Z","last_sign_in_at":null}`
}

func invitationInfoJSON(labels string) string {
	return `{"status":"pending","application":{"id":"app_1","name":"Anka"},"email":"n@b.com","country":"TR","name":null,"profile":{},"inviter_name":null,"labels":` + labels + `,"redirect_url":null,"expires_at":"2026-12-17T00:00:00Z","password":{"allowed":true,"required":true},"user_fields":{"fields":{},"custom":[]}}`
}

func invitationJSON(labels string) string {
	return `{"id":"inv_1","region":"TR","email":"n@b.com","country":"TR","name":null,"labels":` + labels + `,"status":"pending"}`
}

func claimsJSON(labels string) string {
	return `{"iss":"https://api.foxlogin.app","sub":"usr_eu_1","rgn":"EU","app":"app_1","sid":"ses_1","labels":` + labels + `,"iat":1,"exp":2}`
}

func decodeAll(t *testing.T, labels string) (foxlogin.User, foxlogin.InvitationInfo, foxlogin.UserInvitation, foxlogin.SessionClaims) {
	t.Helper()
	var (
		user   foxlogin.User
		info   foxlogin.InvitationInfo
		inv    foxlogin.UserInvitation
		claims foxlogin.SessionClaims
	)
	for name, c := range map[string]struct {
		raw string
		out any
	}{
		"user":            {userJSON(labels), &user},
		"invitation info": {invitationInfoJSON(labels), &info},
		"invitation":      {invitationJSON(labels), &inv},
		"session claims":  {claimsJSON(labels), &claims},
	} {
		if err := json.Unmarshal([]byte(c.raw), c.out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	return user, info, inv, claims
}

func TestListValuedLabelsDecode(t *testing.T) {
	user, info, inv, claims := decodeAll(t, listLabels)
	for name, labels := range map[string]foxlogin.Labels{"user": user.Labels, "invitation info": info.Labels, "invitation": inv.Labels, "session claims": claims.Labels} {
		roles := labels["roles"]
		if !roles.IsList() || !reflect.DeepEqual(roles.Values(), []string{"owner", "staff"}) || !roles.Has("staff") || roles.Has("x") {
			t.Fatalf("%s: roles = %#v", name, roles)
		}
		if _, ok := roles.Value(); ok {
			t.Fatalf("%s: a list has no single value", name)
		}
		if store, ok := labels["store"].Value(); !ok || store != "kadikoy" || labels["store"].IsList() {
			t.Fatalf("%s: store = %#v", name, labels["store"])
		}
		if none := labels["none"]; !none.IsList() || len(none.Values()) != 0 {
			t.Fatalf("%s: none = %#v", name, none)
		}
		// Encoding gives back the same JSON (keys sorted by encoding/json).
		raw, err := json.Marshal(labels)
		if err != nil || string(raw) != `{"none":[],"roles":["owner","staff"],"store":"kadikoy"}` {
			t.Fatalf("%s: encoded %s, %v", name, raw, err)
		}
	}
}

func TestStringValuedLabelsStillDecode(t *testing.T) {
	user, info, inv, claims := decodeAll(t, plainLabels)
	for name, labels := range map[string]foxlogin.Labels{"user": user.Labels, "invitation info": info.Labels, "invitation": inv.Labels, "session claims": claims.Labels} {
		if labels["store"].String() != "kadikoy" || !reflect.DeepEqual(labels["store"].Values(), []string{"kadikoy"}) {
			t.Fatalf("%s: store = %#v", name, labels["store"])
		}
	}
}

func TestLabelsAreBuiltAndRefused(t *testing.T) {
	labels := foxlogin.Labels{"store": foxlogin.Label("kadikoy"), "roles": foxlogin.LabelList("owner", "staff"), "none": foxlogin.LabelList()}
	raw, err := json.Marshal(labels)
	if err != nil || string(raw) != `{"none":[],"roles":["owner","staff"],"store":"kadikoy"}` {
		t.Fatalf("encoded %s, %v", raw, err)
	}
	if got := foxlogin.StringLabels(map[string]string{"store": "kadikoy"}); !reflect.DeepEqual(got, foxlogin.Labels{"store": foxlogin.Label("kadikoy")}) {
		t.Fatalf("StringLabels = %#v", got)
	}
	if raw, _ := json.Marshal(foxlogin.LabelValue{}); string(raw) != `""` {
		t.Fatalf("zero value encoded %s", raw)
	}
	for _, bad := range []string{`{"a":1}`, `{"a":{"b":"c"}}`, `{"a":["b",2]}`, `{"a":null}`, `{"a":["b",null]}`, `{"a":true}`} {
		var out foxlogin.Labels
		if err := json.Unmarshal([]byte(bad), &out); err == nil {
			t.Fatalf("%s decoded to %#v", bad, out)
		}
	}
}

// The management API gets both shapes as they are.
func TestAdminSendsBothLabelShapes(t *testing.T) {
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == foxlogin.DiscoveryPath { // a server without discovery: the built-ins
			http.NotFound(w, r)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies = append(bodies, body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		if strings.HasSuffix(r.URL.Path, "/users") {
			_, _ = w.Write([]byte(userJSON(listLabels)))
			return
		}
		_, _ = w.Write([]byte(invitationJSON(listLabels)))
	}))
	defer srv.Close()
	admin, err := foxlogin.NewAdminClient(foxlogin.AdminOptions{APIKey: "fk_live_x", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	labels := foxlogin.Labels{"store": foxlogin.Label("kadikoy"), "roles": foxlogin.LabelList("owner", "staff")}
	user, err := admin.Users.Create(context.Background(), "app_1", foxlogin.CreateUserInput{Email: "a@b.com", Country: "DE", Labels: labels})
	if err != nil || !user.Labels["roles"].Has("owner") {
		t.Fatalf("user: %#v, %v", user, err)
	}
	inv, err := admin.Invitations.Create(context.Background(), "app_1", foxlogin.CreateInvitationInput{Email: "n@b.com", Country: "TR", Labels: labels})
	if err != nil || !inv.Labels["roles"].Has("staff") {
		t.Fatalf("invitation: %#v, %v", inv, err)
	}
	want := map[string]any{"store": "kadikoy", "roles": []any{"owner", "staff"}}
	for i, body := range bodies {
		if !reflect.DeepEqual(body["labels"], want) {
			t.Fatalf("request %d sent labels %#v", i, body["labels"])
		}
	}
	if len(bodies) != 2 {
		t.Fatalf("%d requests", len(bodies))
	}
}
