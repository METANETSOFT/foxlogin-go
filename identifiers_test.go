package foxlogin_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	foxlogin "github.com/METANETSOFT/foxlogin-go"
)

// Flexible sign-in identifiers: users with an email, a phone and/or a username (email may be
// missing), "requirements" sign-ins, identifier changes and the owner calls.

type idCall struct {
	Method, Path, Query, Auth string
	Body                      map[string]any
}

// identifierServer answers with a handler per "METHOD /path" and records every request.
type identifierServer struct {
	mu     sync.Mutex
	calls  []idCall
	routes map[string]func(w http.ResponseWriter, r idCall)
}

func newIdentifierServer(t *testing.T) (*identifierServer, *httptest.Server) {
	t.Helper()
	s := &identifierServer{routes: map[string]func(http.ResponseWriter, idCall){}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		rec := idCall{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Auth: r.Header.Get("Authorization"), Body: body}
		s.mu.Lock()
		s.calls = append(s.calls, rec)
		h := s.routes[r.Method+" "+r.URL.Path]
		s.mu.Unlock()
		if h == nil {
			writeJSON(w, 404, map[string]any{"error": map[string]any{"code": "not_found", "message": "x"}})
			return
		}
		h(w, rec)
	}))
	t.Cleanup(srv.Close)
	s.on("GET /v1/client/app", func(w http.ResponseWriter, _ idCall) {
		writeJSON(w, 200, map[string]any{"id": "app_1", "sign_in": map[string]any{"password": true}})
	})
	s.on("POST /v1/client/locate", func(w http.ResponseWriter, _ idCall) {
		writeJSON(w, 200, map[string]any{"region": "EU", "host": srv.URL})
	})
	return s, srv
}

func (s *identifierServer) on(route string, h func(http.ResponseWriter, idCall)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.routes[route] = h
}

func (s *identifierServer) to(path string) []idCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []idCall
	for _, c := range s.calls {
		if c.Path == path {
			out = append(out, c)
		}
	}
	return out
}

func newIdentifierClient(t *testing.T, srv *httptest.Server) *foxlogin.Client {
	t.Helper()
	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: srv.URL,
		RegionHosts: map[string]string{"eu": srv.URL, "tr": srv.URL}})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// phoneUser is a user without an email address, as the API sends it.
func phoneUser() map[string]any {
	return map[string]any{
		"id": "usr_eu_2", "region": "EU", "email": nil, "email_verified": false,
		"phone": "+905321234567", "phone_verified": true, "username": "ece_k",
		"name": nil, "country": "TR", "status": "active", "labels": map[string]any{},
		"created_at": "2026-12-13T00:00:00Z", "last_sign_in_at": nil, "frozen": false,
		"identifiers": []any{
			map[string]any{"id": "idn_1", "kind": "phone", "value": "+905321234567", "verified": true,
				"verified_at": "2026-12-13T00:00:00Z", "primary": true, "state": "active", "source": "user",
				"created_at": "2026-12-13T00:00:00Z"},
			map[string]any{"id": "idn_2", "kind": "username", "value": "ece_k", "verified": true,
				"verified_at": "2026-12-13T00:00:00Z", "primary": true, "state": "active", "source": "user",
				"created_at": "2026-12-13T00:00:00Z"},
		},
	}
}

func idSession(user map[string]any, access string) map[string]any {
	return map[string]any{
		"user": user, "session_id": "ses_1", "access_token": access, "refresh_token": "rt_" + access,
		"token_type": "Bearer", "expires_in": 600,
	}
}

// restricted is a sign-in that still owes a field and a verification.
func restricted(user map[string]any) map[string]any {
	return map[string]any{
		"user": user, "session_id": "ses_r", "access_token": "rq1", "refresh_token": "rt_rq1",
		"token_type": "Bearer", "expires_in": 600, "status": "requirements",
		"requirements": []string{"data_required", "verification_required"},
		"details": map[string]any{
			"fields": []string{"name"}, "identifiers": []string{},
			"verify": []any{map[string]any{"id": "idn_9", "kind": "email", "value": "a@b.com"}},
		},
		"requirements_token": "rq1",
	}
}

func TestUserWithoutEmailParses(t *testing.T) {
	var u foxlogin.User
	raw, _ := json.Marshal(phoneUser())
	if err := json.Unmarshal(raw, &u); err != nil {
		t.Fatal(err)
	}
	if u.Email != nil || u.EmailAddress() != "" || u.EmailVerified {
		t.Fatalf("email = %v", u.Email)
	}
	if u.Phone == nil || *u.Phone != "+905321234567" || !u.PhoneVerified || u.Username == nil || *u.Username != "ece_k" {
		t.Fatalf("user = %+v", u)
	}
	if len(u.Identifiers) != 2 || u.Identifiers[0].Kind != foxlogin.IdentifierPhone || !u.Identifiers[0].Primary ||
		!u.Identifiers[0].Verified || u.Identifiers[0].VerifiedAt == nil || u.Identifiers[0].Source != "user" ||
		u.Identifiers[0].State != "active" {
		t.Fatalf("identifiers = %+v", u.Identifiers)
	}

	// A user with an email keeps it.
	var e foxlogin.User
	if err := json.Unmarshal([]byte(`{"id":"usr_eu_1","email":"a@b.com","email_verified":true}`), &e); err != nil {
		t.Fatal(err)
	}
	if e.EmailAddress() != "a@b.com" || e.Phone != nil || e.Identifiers != nil {
		t.Fatalf("user = %+v", e)
	}
}

func TestAppConfigIdentifiersAndFieldModes(t *testing.T) {
	var cfg foxlogin.AppConfig
	raw := `{"id":"app_1","sign_in":{"password":true,"username":true,"sms":true},
	  "identifiers":{"email":"optional","phone":"on","username":"required","guest":true,"default_calling_code":"90"},
	  "user_fields":{"fields":{"email":{"mode":"on","editable":true},"phone":{"mode":"off","editable":false}},
	    "custom":[{"key":"team","label":"Team","type":"text","mode":"on","editable":true,"off_since":null},
	              {"key":"old","label":"Old","type":"text","mode":"off","editable":false,"off_since":"2026-11-01T00:00:00Z"}]}}`
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	id := cfg.Identifiers
	if id == nil || id.Email != foxlogin.FieldOptional || id.Phone != foxlogin.FieldOptional || id.Username != foxlogin.FieldRequired ||
		!id.Guest || id.DefaultCallingCode == nil || *id.DefaultCallingCode != "90" || !cfg.SignIn.SMS {
		t.Fatalf("identifiers = %+v", id)
	}
	if cfg.UserFields.Fields["email"].Mode != "optional" || cfg.UserFields.Fields["phone"].Mode != "off" {
		t.Fatalf("fields = %+v", cfg.UserFields.Fields)
	}
	custom := cfg.UserFields.Custom
	if custom[0].Mode != "optional" || custom[0].OffSince != nil || custom[1].OffSince == nil || *custom[1].OffSince != "2026-11-01T00:00:00Z" {
		t.Fatalf("custom = %+v", custom)
	}

	// An older server without identifiers.
	var old foxlogin.AppConfig
	if err := json.Unmarshal([]byte(`{"id":"app_1","sign_in":{"password":true}}`), &old); err != nil || old.Identifiers != nil {
		t.Fatalf("identifiers = %+v, err = %v", old.Identifiers, err)
	}
}

func TestIdentifierKindReadsTheSignInBox(t *testing.T) {
	cases := []struct{ typed, code, kind, value string }{
		{" ece@anka.com ", "", "email", "ece@anka.com"},
		{"+90 (532) 123-45.67", "", "phone", "+905321234567"},
		{"0532 123 45 67", "90", "phone", "+905321234567"},
		{"00491701234567", "90", "phone", "+491701234567"},
		{"05321234567", "", "username", "05321234567"},
		{"12345", "90", "username", "12345"},
		{"ece_k", "90", "username", "ece_k"},
	}
	for _, tc := range cases {
		kind, value := foxlogin.IdentifierKind(tc.typed, tc.code)
		if kind != tc.kind || value != tc.value {
			t.Errorf("IdentifierKind(%q, %q) = %q, %q; want %q, %q", tc.typed, tc.code, kind, value, tc.kind, tc.value)
		}
	}
}

func TestSignInWithRequirementsKeepsTheRestrictedTokenOutOfTheSession(t *testing.T) {
	s, srv := newIdentifierServer(t)
	user := phoneUser()
	s.on("POST /v1/client/sign_in", func(w http.ResponseWriter, _ idCall) { writeJSON(w, 200, restricted(user)) })
	s.on("GET /v1/client/profile", func(w http.ResponseWriter, _ idCall) { writeJSON(w, 200, user) })
	s.on("PATCH /v1/client/profile", func(w http.ResponseWriter, _ idCall) {
		named := phoneUser()
		named["name"] = "Ece"
		writeJSON(w, 200, named)
	})
	completes := 0
	s.on("POST /v1/client/requirements/complete", func(w http.ResponseWriter, _ idCall) {
		completes++
		if completes == 1 {
			writeJSON(w, 403, map[string]any{"error": map[string]any{
				"code": "requirements_pending", "message": "x",
				"details": map[string]any{
					"requirements": []string{"verification_required"},
					"details":      map[string]any{"fields": []string{}, "identifiers": []string{}, "verify": []any{map[string]any{"id": "idn_9", "kind": "email", "value": "a@b.com"}}},
				},
			}})
			return
		}
		writeJSON(w, 200, idSession(phoneUser(), "full1"))
	})
	c := newIdentifierClient(t, srv)
	ctx := context.Background()

	res, err := c.SignIn(ctx, foxlogin.SignInInput{Identifier: "+90 532 123 45 67", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "requirements" || res.User != nil || res.RequirementsToken != "rq1" || res.ExpiresIn != 600 ||
		len(res.Requirements) != 2 || res.Requirements[0] != foxlogin.RequirementDataRequired ||
		res.RequirementDetails == nil || res.RequirementDetails.Fields[0] != "name" ||
		len(res.RequirementDetails.Verify) != 1 || res.RequirementDetails.Verify[0].Kind != "email" ||
		res.RequirementsUser == nil || res.RequirementsUser.ID != "usr_eu_2" {
		t.Fatalf("result = %+v", res)
	}
	// The phone number was located as a phone and sent as typed.
	if loc := s.to("/v1/client/locate"); len(loc) != 1 || loc[0].Body["phone"] != "+905321234567" {
		t.Fatalf("locate = %+v", loc)
	}
	if in := s.to("/v1/client/sign_in"); in[0].Body["identifier"] != "+90 532 123 45 67" {
		t.Fatalf("sign-in body = %v", in[0].Body)
	}

	// Not signed in: a restricted token is never a session.
	if st := c.State(); st.SignedIn {
		t.Fatal("signed in with a requirements token")
	}
	if tok, err := c.GetToken(ctx); tok != "" || err != nil {
		t.Fatalf("GetToken = %q, %v", tok, err)
	}
	p := c.PendingRequirements()
	if p == nil || p.Token != "rq1" || p.User.ID != "usr_eu_2" || len(p.Requirements) != 2 {
		t.Fatalf("pending = %+v", p)
	}

	// Profile calls use the requirements token.
	if _, err := c.GetProfile(ctx); err != nil {
		t.Fatal(err)
	}
	name := "Ece"
	u, err := c.UpdateProfile(ctx, foxlogin.UpdateProfileInput{Name: &name})
	if err != nil || u.Name == nil || *u.Name != "Ece" {
		t.Fatalf("update = %+v, %v", u, err)
	}
	for _, call := range append(s.to("/v1/client/profile"), s.to("/v1/client/requirements/complete")...) {
		if call.Auth != "Bearer rq1" {
			t.Fatalf("%s %s Authorization = %q", call.Method, call.Path, call.Auth)
		}
	}
	if p := c.PendingRequirements(); p.User.Name == nil {
		t.Fatal("the pending user was not updated")
	}

	// Still owed: "requirements" again, no error.
	res, err = c.CompleteRequirements(ctx)
	if err != nil || res.Status != "requirements" || len(res.Requirements) != 1 || res.Requirements[0] != "verification_required" ||
		len(res.RequirementDetails.Verify) != 1 {
		t.Fatalf("complete = %+v, %v", res, err)
	}
	// Met: a full session.
	res, err = c.CompleteRequirements(ctx)
	if err != nil || res.Status != "signed_in" || res.User == nil {
		t.Fatalf("complete = %+v, %v", res, err)
	}
	if tok, _ := c.GetToken(ctx); tok != "full1" {
		t.Fatalf("token = %q", tok)
	}
	if c.PendingRequirements() != nil {
		t.Fatal("pending requirements not cleared")
	}
	if s := s.to("/v1/client/requirements/complete"); s[1].Auth != "Bearer rq1" {
		t.Fatalf("complete Authorization = %q", s[1].Auth)
	}
}

func TestRefreshThatOwesRequirementsSignsOut(t *testing.T) {
	s, srv := newIdentifierServer(t)
	s.on("POST /v1/client/sign_in", func(w http.ResponseWriter, _ idCall) {
		pair := idSession(testUserJSON(), "at1")
		pair["expires_in"] = 1 // refresh at once
		writeJSON(w, 200, pair)
	})
	s.on("POST /v1/client/token", func(w http.ResponseWriter, _ idCall) {
		r := restricted(testUserJSON())
		delete(r, "user")
		writeJSON(w, 200, r)
	})
	c := newIdentifierClient(t, srv)
	ctx := context.Background()
	if _, err := c.SignIn(ctx, foxlogin.SignInInput{Email: "a@b.com", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	_, err := c.GetToken(ctx)
	assertCode(t, err, foxlogin.CodeRequirementsPending)
	var fe *foxlogin.Error
	errors.As(err, &fe)
	if fe.Status != 403 || len(fe.Requirements()) != 2 {
		t.Fatalf("err = %+v", fe)
	}
	if c.State().SignedIn || c.PendingRequirements() == nil || c.PendingRequirements().Token != "rq1" {
		t.Fatal("the restricted refresh was stored as the session")
	}
}

// assertCode is assertFoxError without the 401 check.
func assertCode(t *testing.T, err error, code string) {
	t.Helper()
	var fe *foxlogin.Error
	if !errors.As(err, &fe) {
		t.Fatalf("expected *foxlogin.Error with code %q, got %T: %v", code, err, err)
	}
	if fe.Code != code {
		t.Fatalf("code = %q, want %q (%v)", fe.Code, code, err)
	}
}

func testUserJSON() map[string]any {
	raw, _ := json.Marshal(testUser())
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return m
}

func TestSignUpWithPhoneUsernameAndGuest(t *testing.T) {
	s, srv := newIdentifierServer(t)
	s.on("POST /v1/client/sign_up", func(w http.ResponseWriter, r idCall) {
		if r.Body["email"] == nil && r.Body["phone"] == nil {
			writeJSON(w, 200, idSession(phoneUser(), "u1")) // username only: signed in at once
			return
		}
		ch := "email"
		if r.Body["email"] == nil {
			ch = "phone"
		}
		writeJSON(w, 202, map[string]any{"status": "verification_sent", "channel": ch})
	})
	s.on("POST /v1/client/sign_up/verify", func(w http.ResponseWriter, _ idCall) { writeJSON(w, 200, idSession(phoneUser(), "v1")) })
	guest := false
	s.on("POST /v1/client/sign_up/guest", func(w http.ResponseWriter, _ idCall) {
		if !guest {
			writeJSON(w, 403, map[string]any{"error": map[string]any{"code": "guest_disabled", "message": "x"}})
			return
		}
		writeJSON(w, 200, idSession(phoneUser(), "g1"))
	})
	c := newIdentifierClient(t, srv)
	ctx := context.Background()

	res, err := c.SignUp(ctx, foxlogin.SignUpInput{Phone: "+905321234567", Username: "ece_k", Password: "pw", Country: "TR"})
	if err != nil || res.Status != "verification_sent" || res.Channel != "phone" || res.SignIn != nil {
		t.Fatalf("sign-up = %+v, %v", res, err)
	}
	b := s.to("/v1/client/sign_up")[0].Body
	if b["phone"] != "+905321234567" || b["username"] != "ece_k" || b["email"] != nil || b["labels"] != nil || b["country"] != "TR" {
		t.Fatalf("sign-up body = %v", b)
	}
	// The code is checked where it was sent, by phone.
	if _, err := c.VerifySignUp(ctx, foxlogin.VerifySignUpInput{Phone: "+905321234567", Code: "123456"}); err != nil {
		t.Fatal(err)
	}
	v := s.to("/v1/client/sign_up/verify")[0].Body
	if v["phone"] != "+905321234567" || v["code"] != "123456" || v["email"] != nil {
		t.Fatalf("verify body = %v", v)
	}
	if n := len(s.to("/v1/client/locate")); n != 0 {
		t.Fatalf("locate calls = %d, want 0 (host remembered from sign-up)", n)
	}

	// Username only: signed in at once.
	res, err = c.SignUp(ctx, foxlogin.SignUpInput{Username: "ece_k", Country: "TR"})
	if err != nil || res.Status != "signed_in" || res.SignIn == nil || res.SignIn.User == nil {
		t.Fatalf("username sign-up = %+v, %v", res, err)
	}
	if tok, _ := c.GetToken(ctx); tok != "u1" {
		t.Fatalf("token = %q", tok)
	}

	// Refused before anything is sent.
	before := len(s.to("/v1/client/sign_up"))
	_, err = c.SignUp(ctx, foxlogin.SignUpInput{Country: "TR", Password: "pw"})
	assertCode(t, err, foxlogin.CodeMissingIdentifier)
	_, err = c.SignUp(ctx, foxlogin.SignUpInput{Phone: "0532", Country: "TR"})
	assertCode(t, err, foxlogin.CodeInvalidPhone)
	_, err = c.SignUp(ctx, foxlogin.SignUpInput{Username: "a@b", Country: "TR"})
	assertCode(t, err, foxlogin.CodeInvalidUsername)
	if len(s.to("/v1/client/sign_up")) != before {
		t.Fatal("a refused sign-up was sent")
	}

	// Guests.
	_, err = c.SignUpAsGuest(ctx, foxlogin.GuestSignUpInput{Country: "TR"})
	assertCode(t, err, foxlogin.CodeGuestDisabled)
	guest = true
	g, err := c.SignUpAsGuest(ctx, foxlogin.GuestSignUpInput{Country: "TR"})
	if err != nil || g.Status != "signed_in" {
		t.Fatalf("guest = %+v, %v", g, err)
	}
	if b := s.to("/v1/client/sign_up/guest")[1].Body; b["country"] != "TR" || len(b) != 1 {
		t.Fatalf("guest body = %v", b)
	}
}

func TestSignInCodesResetAndLocateByIdentifier(t *testing.T) {
	s, srv := newIdentifierServer(t)
	s.on("POST /v1/client/sign_in/code", func(w http.ResponseWriter, _ idCall) {
		writeJSON(w, 202, map[string]any{"status": "code_sent"})
	})
	s.on("POST /v1/client/sign_in/code/verify", func(w http.ResponseWriter, _ idCall) { writeJSON(w, 200, idSession(phoneUser(), "c1")) })
	s.on("POST /v1/client/password_reset", func(w http.ResponseWriter, _ idCall) { writeJSON(w, 202, map[string]any{"status": "code_sent"}) })
	s.on("POST /v1/client/password_reset/confirm", func(w http.ResponseWriter, _ idCall) { writeJSON(w, 200, idSession(phoneUser(), "p1")) })
	c := newIdentifierClient(t, srv)
	ctx := context.Background()

	if r, err := c.SendSignInCode(ctx, foxlogin.SendSignInCodeInput{Identifier: "+905321234567"}); err != nil || r.Status != "code_sent" {
		t.Fatalf("send = %+v, %v", r, err)
	}
	if res, err := c.SignInWithCode(ctx, foxlogin.SignInWithCodeInput{Identifier: "+905321234567", Code: "111111"}); err != nil || res.Status != "signed_in" {
		t.Fatalf("verify = %+v, %v", res, err)
	}
	if b := s.to("/v1/client/sign_in/code")[0].Body; b["identifier"] != "+905321234567" || len(b) != 1 {
		t.Fatalf("send body = %v", b)
	}
	if b := s.to("/v1/client/sign_in/code/verify")[0].Body; b["identifier"] != "+905321234567" || b["code"] != "111111" {
		t.Fatalf("verify body = %v", b)
	}

	if _, err := c.StartPasswordReset(ctx, foxlogin.StartPasswordResetInput{Identifier: "+905321234567"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ConfirmPasswordReset(ctx, foxlogin.ConfirmPasswordResetInput{Identifier: "+905321234567", Code: "2", Password: "new"}); err != nil {
		t.Fatal(err)
	}
	if b := s.to("/v1/client/password_reset")[0].Body; b["identifier"] != "+905321234567" || b["email"] != nil {
		t.Fatalf("reset body = %v", b)
	}
	if b := s.to("/v1/client/password_reset/confirm")[0].Body; b["identifier"] != "+905321234567" || b["password"] != "new" {
		t.Fatalf("confirm body = %v", b)
	}
	// The email alias still sends "email".
	if _, err := c.StartPasswordReset(ctx, foxlogin.StartPasswordResetInput{Email: "a@b.com"}); err != nil {
		t.Fatal(err)
	}
	if b := s.to("/v1/client/password_reset")[1].Body; b["email"] != "a@b.com" || b["identifier"] != nil {
		t.Fatalf("reset body = %v", b)
	}

	if _, err := c.Locate(ctx, foxlogin.LocateInput{Identifier: "ece_k"}); err != nil {
		t.Fatal(err)
	}
	loc := s.to("/v1/client/locate")
	if last := loc[len(loc)-1].Body; last["identifier"] != "ece_k" || len(last) != 1 {
		t.Fatalf("locate body = %v", last)
	}
	host, err := c.HostForIdentifier(ctx, "+905321234567")
	if err != nil || host != srv.URL {
		t.Fatalf("host = %q, %v", host, err)
	}
}

func TestIdentifierChangeFlow(t *testing.T) {
	s, srv := newIdentifierServer(t)
	s.on("POST /v1/client/sign_in", func(w http.ResponseWriter, _ idCall) { writeJSON(w, 200, idSession(phoneUser(), "at1")) })
	change := func(done ...bool) map[string]any {
		steps := []any{}
		for i, name := range []string{"factor", "new_code"} {
			steps = append(steps, map[string]any{"step": name, "done": i < len(done) && done[i]})
		}
		return map[string]any{"change": map[string]any{"id": "chg_1", "action": "change", "kind": "phone",
			"steps": steps, "factors": []string{"totp", "passkey"}, "expires_at": "2026-12-13T01:00:00Z"}}
	}
	s.on("GET /v1/client/identifiers", func(w http.ResponseWriter, _ idCall) {
		writeJSON(w, 200, map[string]any{"identifiers": phoneUser()["identifiers"],
			"factors": map[string]any{"totp": true, "passkey": false, "recovery_codes": true}, "frozen": false})
	})
	s.on("POST /v1/client/identifiers/changes", func(w http.ResponseWriter, _ idCall) { writeJSON(w, 201, change()) })
	s.on("POST /v1/client/identifiers/changes/chg_1/passkey/options", func(w http.ResponseWriter, _ idCall) {
		writeJSON(w, 200, map[string]any{"passkey_token": "pkt_1", "options": map[string]any{"publicKey": map[string]any{}}})
	})
	s.on("POST /v1/client/identifiers/changes/chg_1/factor", func(w http.ResponseWriter, _ idCall) { writeJSON(w, 200, change(true)) })
	s.on("POST /v1/client/identifiers/changes/chg_1/resend", func(w http.ResponseWriter, _ idCall) { writeJSON(w, 200, change(true)) })
	s.on("POST /v1/client/identifiers/changes/chg_1/confirm", func(w http.ResponseWriter, _ idCall) {
		u := phoneUser()
		u["phone"] = "+905329999999"
		writeJSON(w, 200, map[string]any{"user": u, "identifiers": u["identifiers"]})
	})
	s.on("DELETE /v1/client/identifiers/changes/chg_2", func(w http.ResponseWriter, _ idCall) { w.WriteHeader(204) })
	s.on("POST /v1/client/identifiers/idn_2/primary", func(w http.ResponseWriter, _ idCall) {
		writeJSON(w, 200, map[string]any{"user": phoneUser(), "identifiers": phoneUser()["identifiers"]})
	})
	s.on("POST /v1/client/identifiers/dispute", func(w http.ResponseWriter, _ idCall) {
		writeJSON(w, 200, map[string]any{"status": "frozen", "dispute_id": "dsp_1", "frozen": true})
	})
	s.on("POST /v1/client/identifiers/disputes/dsp_1/restore", func(w http.ResponseWriter, _ idCall) {
		writeJSON(w, 200, map[string]any{"user": phoneUser(), "identifiers": phoneUser()["identifiers"]})
	})
	c := newIdentifierClient(t, srv)
	ctx := context.Background()

	// Signed out: refused locally.
	_, err := c.ListIdentifiers(ctx)
	assertCode(t, err, "signed_out")

	if _, err := c.SignIn(ctx, foxlogin.SignInInput{Identifier: "ece_k", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	list, err := c.ListIdentifiers(ctx)
	if err != nil || len(list.Identifiers) != 2 || !list.Factors.TOTP || list.Factors.Passkey || !list.Factors.RecoveryCodes || list.Frozen {
		t.Fatalf("list = %+v, %v", list, err)
	}
	ch, err := c.StartIdentifierChange(ctx, foxlogin.StartIdentifierChangeInput{
		Action: foxlogin.IdentifierActionChange, Kind: foxlogin.IdentifierPhone, IdentifierID: "idn_1", Value: "+905329999999",
	})
	if err != nil || ch.ID != "chg_1" || len(ch.Steps) != 2 || ch.Steps[0].Step != foxlogin.StepFactor || ch.StepDone(foxlogin.StepFactor) || ch.Factors[0] != "totp" {
		t.Fatalf("change = %+v, %v", ch, err)
	}
	if b := s.to("/v1/client/identifiers/changes")[0].Body; b["action"] != "change" || b["kind"] != "phone" ||
		b["identifier_id"] != "idn_1" || b["value"] != "+905329999999" {
		t.Fatalf("start body = %v", b)
	}
	opts, err := c.PasskeyOptionsForChange(ctx, "chg_1")
	if err != nil || opts.PasskeyToken != "pkt_1" || !strings.Contains(string(opts.Options), "publicKey") {
		t.Fatalf("options = %+v, %v", opts, err)
	}
	if ch, err = c.SubmitFactor(ctx, "chg_1", foxlogin.StrongFactorInput{TOTP: "222222"}); err != nil || !ch.StepDone(foxlogin.StepFactor) {
		t.Fatalf("factor = %+v, %v", ch, err)
	}
	if b := s.to("/v1/client/identifiers/changes/chg_1/factor")[0].Body; b["totp"] != "222222" || len(b) != 1 {
		t.Fatalf("factor body = %v", b)
	}
	if _, err := c.SubmitFactor(ctx, "chg_1", foxlogin.StrongFactorInput{PasskeyToken: "pkt_1", Credential: map[string]any{"id": "cred"}}); err != nil {
		t.Fatal(err)
	}
	if b := s.to("/v1/client/identifiers/changes/chg_1/factor")[1].Body; b["passkey_token"] != "pkt_1" || b["credential"] == nil {
		t.Fatalf("factor body = %v", b)
	}
	if _, err := c.ResendIdentifierChangeCode(ctx, "chg_1"); err != nil {
		t.Fatal(err)
	}
	up, err := c.ConfirmIdentifierChange(ctx, "chg_1", "333333")
	if err != nil || up.User == nil || *up.User.Phone != "+905329999999" {
		t.Fatalf("confirm = %+v, %v", up, err)
	}
	if st := c.State(); st.User == nil || *st.User.Phone != "+905329999999" {
		t.Fatalf("stored user not updated: %+v", st.User)
	}
	if b := s.to("/v1/client/identifiers/changes/chg_1/confirm")[0].Body; b["code"] != "333333" {
		t.Fatalf("confirm body = %v", b)
	}
	if err := c.CancelIdentifierChange(ctx, "chg_2"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.MakeIdentifierPrimary(ctx, "idn_2"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/client/identifiers", "/v1/client/identifiers/changes", "/v1/client/identifiers/changes/chg_2", "/v1/client/identifiers/idn_2/primary"} {
		calls := s.to(path)
		if len(calls) == 0 || calls[0].Auth != "Bearer at1" {
			t.Fatalf("%s: calls = %+v", path, calls)
		}
	}

	d, err := c.DisputeIdentifierChange(ctx, "idd_eu_abc")
	if err != nil || d.ID != "dsp_1" || !d.Frozen {
		t.Fatalf("dispute = %+v, %v", d, err)
	}
	if b := s.to("/v1/client/identifiers/dispute")[0]; b.Body["token"] != "idd_eu_abc" || b.Auth != "" {
		t.Fatalf("dispute call = %+v", b)
	}
	if _, err := c.RestoreIdentifierDispute(ctx, "dsp_1", foxlogin.StrongFactorInput{RecoveryCode: "abcd-efgh"}); err != nil {
		t.Fatal(err)
	}
	if b := s.to("/v1/client/identifiers/disputes/dsp_1/restore")[0].Body; b["recovery_code"] != "abcd-efgh" {
		t.Fatalf("restore body = %v", b)
	}
}

func TestIdentifierErrorCodes(t *testing.T) {
	s, srv := newIdentifierServer(t)
	s.on("POST /v1/client/sign_in", func(w http.ResponseWriter, _ idCall) { writeJSON(w, 200, idSession(phoneUser(), "at1")) })
	answers := map[string][3]any{
		"add":    {403, "strong_factor_required", map[string]any{"factors": []string{"totp", "passkey"}}},
		"delete": {409, "last_identifier", nil},
		"change": {423, "identifiers_frozen", nil},
		"taken":  {409, "identifier_taken", map[string]any{"kind": "email", "field": "email"}},
		"plan":   {402, "plan_limit", nil},
	}
	s.on("POST /v1/client/identifiers/changes", func(w http.ResponseWriter, r idCall) {
		a := answers[r.Body["action"].(string)]
		writeJSON(w, a[0].(int), map[string]any{"error": map[string]any{"code": a[1], "message": "x", "details": a[2]}})
	})
	s.on("PATCH /v1/client/profile", func(w http.ResponseWriter, _ idCall) {
		writeJSON(w, 409, map[string]any{"error": map[string]any{"code": "identifier_change_2fa_required", "message": "x",
			"details": map[string]any{"field": "phone", "factors": []string{"totp"}, "steps": []string{"factor", "new_code"}}}})
	})
	c := newIdentifierClient(t, srv)
	ctx := context.Background()
	if _, err := c.SignIn(ctx, foxlogin.SignInInput{Email: "a@b.com", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		status int
		code   string
	}{
		"add":    {403, foxlogin.CodeStrongFactorRequired},
		"delete": {409, foxlogin.CodeLastIdentifier},
		"change": {423, foxlogin.CodeIdentifiersFrozen},
		"taken":  {409, foxlogin.CodeIdentifierTaken},
		"plan":   {402, foxlogin.CodePlanLimit},
	}
	for action, w := range want {
		_, err := c.StartIdentifierChange(ctx, foxlogin.StartIdentifierChangeInput{Action: action, Kind: "email", Value: "x@y.com"})
		if !foxlogin.HasCode(err, w.code) {
			t.Fatalf("%s: err = %v, want %s", action, err, w.code)
		}
		var fe *foxlogin.Error
		errors.As(err, &fe)
		if fe.Status != w.status {
			t.Fatalf("%s: status = %d", action, fe.Status)
		}
		if action == "add" {
			if f := fe.Factors(); len(f) != 2 || f[0] != "totp" {
				t.Fatalf("factors = %v", f)
			}
		}
	}
	_, err := c.UpdateProfile(ctx, foxlogin.UpdateProfileInput{Profile: map[string]any{"phone": "+905321234567"}})
	assertCode(t, err, foxlogin.CodeIdentifierChange2FARequired)
	var pe *foxlogin.Error
	if errors.As(err, &pe); pe.Status != 409 || pe.Details["field"] != "phone" || len(pe.Factors()) != 1 {
		t.Fatalf("profile error = %+v", pe)
	}
	if foxlogin.HasCode(nil, foxlogin.CodeLinkStale) || foxlogin.HasCode(errors.New("x"), "x") {
		t.Fatal("HasCode matched a non-Fox error")
	}
}

func TestVerifyTokenRefusesARequirementsToken(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := foxlogin.NewStaticKeySource(map[string]ed25519.PublicKey{"eu-v1": edPub})
	opts := foxlogin.VerifyOptions{Keys: keys, ApplicationID: "app_1"}
	ctx := context.Background()

	withReq := goodClaims()
	withReq["req"] = []string{"data_required"}
	_, err = foxlogin.VerifyToken(ctx, signEd(t, edPriv, map[string]any{"alg": "EdDSA", "kid": "eu-v1"}, withReq), opts)
	assertCode(t, err, foxlogin.CodeRequirementsPending)
	var fe *foxlogin.Error
	errors.As(err, &fe)
	if fe.Status != 403 || len(fe.Requirements()) != 1 || fe.Requirements()[0] != "data_required" {
		t.Fatalf("err = %+v", fe)
	}

	// An empty req and the identifier claims: a normal token.
	plain := goodClaims()
	plain["req"] = []string{}
	delete(plain, "email")
	delete(plain, "email_verified")
	plain["phone_number"] = "+905321234567"
	plain["phone_number_verified"] = true
	plain["preferred_username"] = "ece_k"
	claims, err := foxlogin.VerifyToken(ctx, signEd(t, edPriv, map[string]any{"alg": "EdDSA", "kid": "eu-v1"}, plain), opts)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Email != "" || claims.EmailVerified != nil || claims.PhoneNumber != "+905321234567" ||
		claims.PhoneNumberVerified == nil || !*claims.PhoneNumberVerified || claims.PreferredUsername != "ece_k" || len(claims.Req) != 0 {
		t.Fatalf("claims = %+v", claims)
	}
}

func TestServerIdentifierCalls(t *testing.T) {
	s, srv := newIdentifierServer(t)
	s.on("POST /v1/applications/app_1/users", func(w http.ResponseWriter, r idCall) {
		if r.Body["username"] == "taken" {
			writeJSON(w, 409, map[string]any{"error": map[string]any{"code": "identifier_taken", "message": "x"}})
			return
		}
		writeJSON(w, 201, phoneUser())
	})
	s.on("GET /v1/applications/app_1/users", func(w http.ResponseWriter, _ idCall) {
		writeJSON(w, 200, map[string]any{"data": []any{phoneUser()}, "next_cursor": nil, "regions_unavailable": []string{}, "partial": false})
	})
	s.on("PUT /v1/applications/app_1/users/usr_eu_2/labels", func(w http.ResponseWriter, r idCall) { writeJSON(w, 200, r.Body) })
	s.on("GET /v1/applications/app_1/users/usr_eu_2/identifiers", func(w http.ResponseWriter, _ idCall) {
		writeJSON(w, 200, map[string]any{"identifiers": phoneUser()["identifiers"], "frozen": true})
	})
	s.on("POST /v1/applications/app_1/users/usr_eu_2/identifiers", func(w http.ResponseWriter, r idCall) {
		if r.Auth == "Bearer sk_live_support" {
			writeJSON(w, 202, map[string]any{"status": "approval_requested", "request": map[string]any{"id": "apr_1"}})
			return
		}
		writeJSON(w, 201, map[string]any{"user": phoneUser(), "identifiers": phoneUser()["identifiers"]})
	})
	s.on("PATCH /v1/applications/app_1/users/usr_eu_2/identifiers/idn_1", func(w http.ResponseWriter, _ idCall) {
		writeJSON(w, 200, phoneUser()["identifiers"].([]any)[0])
	})
	s.on("DELETE /v1/applications/app_1/users/usr_eu_2/identifiers/idn_1", func(w http.ResponseWriter, _ idCall) {
		writeJSON(w, 409, map[string]any{"error": map[string]any{"code": "required_identifier", "message": "x"}})
	})
	s.on("POST /v1/applications/app_1/users/usr_eu_2/unfreeze", func(w http.ResponseWriter, _ idCall) { writeJSON(w, 200, phoneUser()) })
	s.on("POST /v1/links/verify", func(w http.ResponseWriter, r idCall) {
		if r.Body["token"] == "mlt_old" {
			writeJSON(w, 410, map[string]any{"error": map[string]any{"code": "link_stale", "message": "x"}})
			return
		}
		writeJSON(w, 200, map[string]any{"valid": true, "user_id": "usr_eu_2", "identifier": map[string]any{"id": "idn_9", "kind": "email", "value": "a@b.com"}})
	})
	srvc, err := foxlogin.NewAdminClient(foxlogin.AdminOptions{APIKey: "sk_live_x", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	u, err := srvc.Users.Create(ctx, "app_1", foxlogin.CreateUserInput{Phone: "+905321234567", PhoneVerified: true, Username: "ece_k", Country: "TR"})
	if err != nil || u.Email != nil || *u.Phone != "+905321234567" {
		t.Fatalf("create = %+v, %v", u, err)
	}
	b := s.to("/v1/applications/app_1/users")[0].Body
	if b["phone"] != "+905321234567" || b["phone_verified"] != true || b["username"] != "ece_k" || b["email"] != nil || b["email_verified"] != nil {
		t.Fatalf("create body = %v", b)
	}
	_, err = srvc.Users.Create(ctx, "app_1", foxlogin.CreateUserInput{Username: "taken", Country: "TR"})
	assertCode(t, err, foxlogin.CodeIdentifierTaken)
	_, err = srvc.Users.Create(ctx, "app_1", foxlogin.CreateUserInput{Country: "TR"})
	assertCode(t, err, foxlogin.CodeMissingIdentifier)

	f := false
	list, err := srvc.Users.List(ctx, "app_1", foxlogin.ListUsersInput{EmailVerified: &f, PhoneVerified: &f, Labels: []string{"store:a"}, Limit: 10})
	if err != nil || len(list.Data) != 1 || list.Data[0].Email != nil {
		t.Fatalf("list = %+v, %v", list, err)
	}
	q := s.to("/v1/applications/app_1/users")[len(s.to("/v1/applications/app_1/users"))-1].Query
	for _, want := range []string{"email_verified=false", "phone_verified=false", "label=store%3Aa", "limit=10"} {
		if !strings.Contains(q, want) {
			t.Fatalf("query %q lacks %q", q, want)
		}
	}

	labels, err := srvc.Users.SetLabels(ctx, "app_1", "usr_eu_2", foxlogin.Labels{"plan": foxlogin.Label("pro")})
	if v, _ := labels["plan"].Value(); err != nil || v != "pro" {
		t.Fatalf("labels = %v, %v", labels, err)
	}
	if b := s.to("/v1/applications/app_1/users/usr_eu_2/labels")[0]; b.Method != "PUT" || b.Body["plan"] != "pro" {
		t.Fatalf("labels call = %+v", b)
	}

	ids, err := srvc.Users.ListIdentifiers(ctx, "app_1", "usr_eu_2")
	if err != nil || len(ids.Identifiers) != 2 || !ids.Frozen {
		t.Fatalf("identifiers = %+v, %v", ids, err)
	}
	tr := true
	added, err := srvc.Users.AddIdentifier(ctx, "app_1", "usr_eu_2", foxlogin.AddIdentifierInput{Kind: "email", Value: "a@b.com", Verified: &tr})
	if err != nil || added.ApprovalRequested() || added.User == nil || len(added.Identifiers) != 2 {
		t.Fatalf("add = %+v, %v", added, err)
	}
	if b := s.to("/v1/applications/app_1/users/usr_eu_2/identifiers")[1].Body; b["kind"] != "email" || b["value"] != "a@b.com" || b["verified"] != true || b["primary"] != nil {
		t.Fatalf("add body = %v", b)
	}
	updated, err := srvc.Users.UpdateIdentifier(ctx, "app_1", "usr_eu_2", "idn_1", foxlogin.UpdateIdentifierInput{Primary: &tr})
	if err != nil || updated.Identifier == nil || updated.Identifier.ID != "idn_1" {
		t.Fatalf("update = %+v, %v", updated, err)
	}
	_, err = srvc.Users.DeleteIdentifier(ctx, "app_1", "usr_eu_2", "idn_1")
	assertCode(t, err, foxlogin.CodeRequiredIdentifier)
	unfrozen, err := srvc.Users.Unfreeze(ctx, "app_1", "usr_eu_2")
	if err != nil || unfrozen.User == nil || unfrozen.User.ID != "usr_eu_2" {
		t.Fatalf("unfreeze = %+v, %v", unfrozen, err)
	}

	support, _ := foxlogin.NewAdminClient(foxlogin.AdminOptions{APIKey: "sk_live_support", BaseURL: srv.URL})
	req, err := support.Users.AddIdentifier(ctx, "app_1", "usr_eu_2", foxlogin.AddIdentifierInput{Kind: "phone", Value: "+905321111111"})
	if err != nil || !req.ApprovalRequested() || req.Request["id"] != "apr_1" {
		t.Fatalf("support add = %+v, %v", req, err)
	}

	link, err := srvc.Links.Verify(ctx, "mlt_new", foxlogin.VerifyLinkOptions{ExpectEmail: "a@b.com", ExpectUserID: "usr_eu_2"})
	if err != nil || !link.Valid || link.UserID != "usr_eu_2" || link.Identifier == nil || link.Identifier.Value != "a@b.com" {
		t.Fatalf("link = %+v, %v", link, err)
	}
	if b := s.to("/v1/links/verify")[0]; b.Body["expect_email"] != "a@b.com" || b.Body["expect_user_id"] != "usr_eu_2" || b.Auth != "Bearer sk_live_x" {
		t.Fatalf("link call = %+v", b)
	}
	_, err = srvc.Links.Verify(ctx, "mlt_old", foxlogin.VerifyLinkOptions{})
	assertCode(t, err, foxlogin.CodeLinkStale)
	var fe *foxlogin.Error
	errors.As(err, &fe)
	if fe.Status != 410 {
		t.Fatalf("status = %d", fe.Status)
	}
	if b := s.to("/v1/links/verify")[1].Body; len(b) != 1 {
		t.Fatalf("link body = %v", b)
	}

	// A link identifier sent as a string.
	var li foxlogin.LinkVerification
	if err := json.Unmarshal([]byte(`{"valid":true,"user_id":"u","identifier":"a@b.com"}`), &li); err != nil || li.Identifier.Value != "a@b.com" {
		t.Fatalf("link = %+v, %v", li, err)
	}
}

// A change started before 2026-12-15 may still carry an old_code step; the deprecated
// SubmitOldCode keeps working for it.
func TestLegacyChangeStillTakesTheOldCode(t *testing.T) {
	s, srv := newIdentifierServer(t)
	s.on("POST /v1/client/sign_in", func(w http.ResponseWriter, _ idCall) { writeJSON(w, 200, idSession(phoneUser(), "at1")) })
	s.on("POST /v1/client/identifiers/changes/chg_1/old_code", func(w http.ResponseWriter, _ idCall) {
		writeJSON(w, 200, map[string]any{"change": map[string]any{"id": "chg_1", "action": "change", "kind": "email",
			"steps": []any{map[string]any{"step": "old_code", "done": true}, map[string]any{"step": "factor", "done": false},
				map[string]any{"step": "new_code", "done": false}}}})
	})
	c := newIdentifierClient(t, srv)
	ctx := context.Background()
	if _, err := c.SignIn(ctx, foxlogin.SignInInput{Identifier: "ece_k", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	ch, err := c.SubmitOldCode(ctx, "chg_1", "111111")
	if err != nil || !ch.StepDone(foxlogin.StepOldCode) || ch.StepDone(foxlogin.StepFactor) {
		t.Fatalf("old code = %+v, %v", ch, err)
	}
	if b := s.to("/v1/client/identifiers/changes/chg_1/old_code")[0].Body; b["code"] != "111111" {
		t.Fatalf("old code body = %v", b)
	}
}
