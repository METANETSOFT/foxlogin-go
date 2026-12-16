package foxgin_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	foxgin "github.com/METANETSOFT/foxlogin-go/gin"
	"github.com/METANETSOFT/foxlogin-go/nethttp"
	"github.com/METANETSOFT/foxlogin-go/server"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func setup(t *testing.T) (*gin.Engine, func(labels server.Labels, authTime int64) string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opts := foxgin.Options{VerifyOptions: server.VerifyOptions{
		Keys:          server.NewStaticKeySource(map[string]ed25519.PublicKey{"eu-v1": pub}),
		ApplicationID: "app_1",
	}}
	sign := func(labels server.Labels, authTime int64) string {
		now := time.Now()
		tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, server.SessionClaims{
			Region: "EU", ApplicationID: "app_1", Audience: "app_1", SessionID: "ses_1", Labels: labels, AuthTime: authTime,
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer: server.Issuer, Subject: "usr_eu_1",
				IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(10 * time.Minute)),
			},
		})
		tok.Header["kid"] = "eu-v1"
		s, err := tok.SignedString(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	me := func(c *gin.Context) {
		u := foxgin.User(c)
		if u == nil {
			c.String(200, "anonymous")
			return
		}
		if nethttp.User(c.Request.Context()) != u {
			c.String(500, "request context not set")
			return
		}
		c.String(200, u.Subject)
	}
	r.GET("/me", foxgin.RequireAuth(opts), me)
	r.GET("/maybe", foxgin.OptionalAuth(opts), me)
	r.GET("/admin", foxgin.RequireAuth(opts), foxgin.RequireLabel("role", "admin"), me)
	r.GET("/fresh", foxgin.RequireAuth(opts), foxgin.RequireFreshAuth(server.FreshAuthOptions{MaxAge: 5 * time.Minute}), me)
	return r, sign
}

func get(r http.Handler, path, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func wantError(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var body nethttp.ErrorBody
	if w.Code != status || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error.Code != code {
		t.Fatalf("got %d %s, want %d %s", w.Code, w.Body.String(), status, code)
	}
}

func TestGin(t *testing.T) {
	r, sign := setup(t)
	now := time.Now().Unix()

	if w := get(r, "/me", sign(server.Labels{}, now)); w.Code != 200 || w.Body.String() != "usr_eu_1" {
		t.Fatalf("valid token: %d %q", w.Code, w.Body.String())
	}
	wantError(t, get(r, "/me", ""), 401, "signed_out")
	wantError(t, get(r, "/me", "bad.token.here"), 401, "invalid_token")

	if w := get(r, "/maybe", ""); w.Code != 200 || w.Body.String() != "anonymous" {
		t.Fatalf("optional without token: %d %q", w.Code, w.Body.String())
	}
	if w := get(r, "/maybe", sign(server.Labels{}, now)); w.Body.String() != "usr_eu_1" {
		t.Fatalf("optional with token: %q", w.Body.String())
	}

	if w := get(r, "/admin", sign(server.Labels{"role": server.Label("admin")}, now)); w.Code != 200 {
		t.Fatalf("admin: %d %s", w.Code, w.Body.String())
	}
	wantError(t, get(r, "/admin", sign(server.Labels{"role": server.Label("viewer")}, now)), 403, "forbidden")
	wantError(t, get(r, "/admin", ""), 401, "signed_out")

	if w := get(r, "/fresh", sign(server.Labels{}, now)); w.Code != 200 {
		t.Fatalf("fresh: %d %s", w.Code, w.Body.String())
	}
	wantError(t, get(r, "/fresh", sign(server.Labels{}, now-3600)), 403, "step_up_required")
}
