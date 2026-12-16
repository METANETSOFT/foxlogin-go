package nethttp_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/METANETSOFT/foxlogin-go/nethttp"
	"github.com/METANETSOFT/foxlogin-go/server"
	"github.com/golang-jwt/jwt/v5"
)

const kid = "eu-v1"

type issuer struct {
	priv ed25519.PrivateKey
	opts nethttp.Options
}

func newIssuer(t *testing.T) issuer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := server.NewStaticKeySource(map[string]ed25519.PublicKey{kid: pub})
	return issuer{priv: priv, opts: nethttp.Options{VerifyOptions: server.VerifyOptions{Keys: keys, ApplicationID: "app_1"}}}
}

func (is issuer) sign(t *testing.T, app string, labels server.Labels, req []string, authTime int64) string {
	t.Helper()
	now := time.Now()
	claims := server.SessionClaims{
		Region: "EU", ApplicationID: app, Audience: app, SessionID: "ses_1", Labels: labels, Req: req, AuthTime: authTime,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: server.Issuer, Subject: "usr_eu_1",
			IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(10 * time.Minute)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = kid
	s, err := tok.SignedString(is.priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var echoUser = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	c := nethttp.User(r.Context())
	if c == nil {
		_, _ = w.Write([]byte("anonymous"))
		return
	}
	_, _ = w.Write([]byte(c.Subject))
})

func do(h http.Handler, mod func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	if mod != nil {
		mod(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func bearer(tok string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) }
}

func errorCode(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status = %d, want %d (%s)", w.Code, status, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content type = %q", ct)
	}
	var body nethttp.ErrorBody
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Error.Code != code || body.Error.Message == "" {
		t.Fatalf("body = %+v, want code %q", body, code)
	}
}

func TestRequireAuth(t *testing.T) {
	is := newIssuer(t)
	h := nethttp.RequireAuth(is.opts)(echoUser)

	if w := do(h, bearer(is.sign(t, "app_1", server.Labels{}, nil, 0))); w.Code != 200 || w.Body.String() != "usr_eu_1" {
		t.Fatalf("valid header token: %d %q", w.Code, w.Body.String())
	}
	cookie := func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: nethttp.DefaultCookie, Value: is.sign(t, "app_1", server.Labels{}, nil, 0)})
	}
	if w := do(h, cookie); w.Code != 200 || w.Body.String() != "usr_eu_1" {
		t.Fatalf("valid cookie token: %d %q", w.Code, w.Body.String())
	}
	headerOnly := is.opts
	headerOnly.HeaderOnly = true
	errorCode(t, do(nethttp.RequireAuth(headerOnly)(echoUser), cookie), 401, "signed_out")

	errorCode(t, do(h, nil), 401, "signed_out")
	errorCode(t, do(h, bearer("not.a.jwt")), 401, "invalid_token")
	errorCode(t, do(h, bearer(is.sign(t, "app_other", server.Labels{}, nil, 0))), 401, "wrong_application")
	errorCode(t, do(h, bearer(is.sign(t, "app_1", server.Labels{}, []string{"data_required"}, 0))), 403, "requirements_pending")
}

func TestOptionalAuth(t *testing.T) {
	is := newIssuer(t)
	h := nethttp.OptionalAuth(is.opts)(echoUser)
	if w := do(h, nil); w.Code != 200 || w.Body.String() != "anonymous" {
		t.Fatalf("no token: %d %q", w.Code, w.Body.String())
	}
	if w := do(h, bearer("bad")); w.Code != 200 || w.Body.String() != "anonymous" {
		t.Fatalf("bad token: %d %q", w.Code, w.Body.String())
	}
	if w := do(h, bearer(is.sign(t, "app_1", server.Labels{}, nil, 0))); w.Body.String() != "usr_eu_1" {
		t.Fatalf("good token: %q", w.Body.String())
	}
}

func TestRequireLabel(t *testing.T) {
	is := newIssuer(t)
	h := nethttp.RequireAuth(is.opts)(nethttp.RequireLabel("role", "admin", "editor")(echoUser))

	admin := is.sign(t, "app_1", server.Labels{"role": server.LabelList("staff", "admin")}, nil, 0)
	if w := do(h, bearer(admin)); w.Code != 200 {
		t.Fatalf("admin: %d %s", w.Code, w.Body.String())
	}
	viewer := is.sign(t, "app_1", server.Labels{"role": server.Label("viewer")}, nil, 0)
	errorCode(t, do(h, bearer(viewer)), 403, "forbidden")
	errorCode(t, do(h, bearer(is.sign(t, "app_1", server.Labels{}, nil, 0))), 403, "forbidden")
	errorCode(t, do(h, nil), 401, "signed_out")

	// Without RequireAuth in front there is no user: 401, never a pass.
	errorCode(t, do(nethttp.RequireLabel("role")(echoUser), nil), 401, "signed_out")
}

func TestRequireFreshAuth(t *testing.T) {
	is := newIssuer(t)
	h := nethttp.RequireAuth(is.opts)(nethttp.RequireFreshAuth(server.FreshAuthOptions{MaxAge: 5 * time.Minute})(echoUser))
	if w := do(h, bearer(is.sign(t, "app_1", server.Labels{}, nil, time.Now().Unix()))); w.Code != 200 {
		t.Fatalf("fresh: %d %s", w.Code, w.Body.String())
	}
	w := do(h, bearer(is.sign(t, "app_1", server.Labels{}, nil, time.Now().Add(-time.Hour).Unix())))
	errorCode(t, w, 403, "step_up_required")
	var body nethttp.ErrorBody
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if body.Error.Details["factor"] != "password" {
		t.Fatalf("details = %v", body.Error.Details)
	}
}

func TestBearerToken(t *testing.T) {
	for in, want := range map[string]string{
		"Bearer abc.def.ghi":   "abc.def.ghi",
		"bearer  abc.def.ghi ": "abc.def.ghi",
		"Basic abc":            "",
		"Bearer":               "",
		"Bearer a b":           "",
		"":                     "",
	} {
		if got := nethttp.BearerToken(in); got != want {
			t.Errorf("BearerToken(%q) = %q, want %q", in, got, want)
		}
	}
}
