package foxlogin_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	foxlogin "github.com/METANETSOFT/foxlogin-go"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// goodClaims are the claims of a session token that is valid now.
func goodClaims() map[string]any {
	now := time.Now().Unix()
	return map[string]any{
		"iss": "https://api.foxlogin.app", "sub": "usr_eu_1", "iat": now, "exp": now + 600,
		"region": "EU", "app": "app_1", "sid": "ses_1", "labels": map[string]string{},
		"amr": []string{"pwd", "otp"}, "auth_time": now - 30, "mfa": true, "mfa_time": now - 20,
		"email": "a@b.com", "email_verified": true,
	}
}

type rfc9964 struct {
	JWK map[string]any `json:"jwk"`
	JWS string         `json:"jws"`
}

func loadRFC9964(t *testing.T) rfc9964 {
	t.Helper()
	raw, err := os.ReadFile("testdata/rfc9964-ml-dsa-44.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx rfc9964
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	return fx
}

// signMLDSA signs header.payload with the private key of the RFC 9964 example (seed in the
// fixture's jwk.priv), using a maintained ML-DSA library.
func signMLDSA(t *testing.T, fx rfc9964, header, payload map[string]any) string {
	t.Helper()
	seedRaw, err := base64.RawURLEncoding.DecodeString(fx.JWK["priv"].(string))
	if err != nil || len(seedRaw) != mldsa44.SeedSize {
		t.Fatalf("seed: %d bytes, err %v", len(seedRaw), err)
	}
	var seed [mldsa44.SeedSize]byte
	copy(seed[:], seedRaw)
	pk, sk := mldsa44.NewKeyFromSeed(&seed)
	if got := b64(pk.Bytes()); got != fx.JWK["pub"] {
		t.Fatal("the seed of the fixture does not give the fixture's public key")
	}
	signingInput := b64(mustJSON(t, header)) + "." + b64(mustJSON(t, payload))
	sig := make([]byte, mldsa44.SignatureSize)
	if err := mldsa44.SignTo(sk, []byte(signingInput), nil, false, sig); err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + b64(sig)
}

func signEd(t *testing.T, priv ed25519.PrivateKey, header, payload map[string]any) string {
	t.Helper()
	signingInput := b64(mustJSON(t, header)) + "." + b64(mustJSON(t, payload))
	return signingInput + "." + b64(ed25519.Sign(priv, []byte(signingInput)))
}

// jwksOf builds a key set with the public ML-DSA-44 key of the fixture and an Ed25519 key.
func jwksOf(t *testing.T, fx rfc9964, edKid string, edPub ed25519.PublicKey) foxlogin.KeySource {
	t.Helper()
	doc := map[string]any{"keys": []map[string]any{
		{"kty": "AKP", "alg": "ML-DSA-44", "kid": fx.JWK["kid"], "pub": fx.JWK["pub"], "use": "sig"},
		{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": edKid, "x": b64(edPub), "use": "sig"},
	}}
	keys, err := foxlogin.NewStaticJWKS(mustJSON(t, doc))
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func TestVerifyTokenPicksTheKeyByKidAndAcceptsBothAlgorithms(t *testing.T) {
	fx := loadRFC9964(t)
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pqKid := fx.JWK["kid"].(string)
	keys := jwksOf(t, fx, "eu-v1", edPub)
	opts := foxlogin.VerifyOptions{Keys: keys, ApplicationID: "app_1"}
	ctx := context.Background()

	// EdDSA, with the new claims.
	edToken := signEd(t, edPriv, map[string]any{"alg": "EdDSA", "typ": "JWT", "kid": "eu-v1"}, goodClaims())
	claims, err := foxlogin.VerifyToken(ctx, edToken, opts)
	if err != nil {
		t.Fatalf("EdDSA token: %v", err)
	}
	if claims.Subject != "usr_eu_1" || !claims.MFA || len(claims.AMR) != 2 || claims.AMR[0] != "pwd" ||
		claims.AuthTime == 0 || claims.MFATime == 0 || claims.Email != "a@b.com" ||
		claims.EmailVerified == nil || !*claims.EmailVerified {
		t.Fatalf("claims = %+v", claims)
	}

	// ML-DSA-44, signed with the key of the RFC 9964 example.
	pqToken := signMLDSA(t, fx, map[string]any{"alg": "ML-DSA-44", "typ": "JWT", "kid": pqKid}, goodClaims())
	claims, err = foxlogin.VerifyToken(ctx, pqToken, opts)
	if err != nil {
		t.Fatalf("ML-DSA-44 token: %v", err)
	}
	if claims.Subject != "usr_eu_1" || claims.ApplicationID != "app_1" || claims.SessionID != "ses_1" {
		t.Fatalf("claims = %+v", claims)
	}

	// A token without the optional claims still verifies, and they are zero.
	bare := goodClaims()
	for _, k := range []string{"amr", "auth_time", "mfa", "mfa_time", "email", "email_verified"} {
		delete(bare, k)
	}
	claims, err = foxlogin.VerifyToken(ctx, signEd(t, edPriv, map[string]any{"alg": "EdDSA", "kid": "eu-v1"}, bare), opts)
	if err != nil {
		t.Fatal(err)
	}
	if claims.AMR != nil || claims.AuthTime != 0 || claims.MFA || claims.Email != "" || claims.EmailVerified != nil {
		t.Fatalf("claims = %+v", claims)
	}

	// The RFC 9964 example itself has a valid signature, but its payload is a sentence, not
	// claims: refused.
	_, err = foxlogin.VerifyToken(ctx, fx.JWS, foxlogin.VerifyOptions{Keys: keys})
	assertFoxError(t, err, "invalid_token")

	refused := map[string]string{
		// The header's algorithm must be the algorithm of the key the kid names.
		"EdDSA header, ML-DSA key": signEd(t, edPriv, map[string]any{"alg": "EdDSA", "kid": pqKid}, goodClaims()),
		"ML-DSA header, Ed key":    signMLDSA(t, fx, map[string]any{"alg": "ML-DSA-44", "kid": "eu-v1"}, goodClaims()),
		"no kid":                   signEd(t, edPriv, map[string]any{"alg": "EdDSA"}, goodClaims()),
		"unknown kid":              signEd(t, edPriv, map[string]any{"alg": "EdDSA", "kid": "nope"}, goodClaims()),
		"alg none":                 b64(mustJSON(t, map[string]any{"alg": "none", "kid": "eu-v1"})) + "." + b64(mustJSON(t, goodClaims())) + ".",
		"alg HS256":                signEd(t, edPriv, map[string]any{"alg": "HS256", "kid": "eu-v1"}, goodClaims()),
		"crit header":              signEd(t, edPriv, map[string]any{"alg": "EdDSA", "kid": "eu-v1", "crit": []string{"x"}, "x": 1}, goodClaims()),
		"b64 header":               signMLDSA(t, fx, map[string]any{"alg": "ML-DSA-44", "kid": pqKid, "b64": false}, goodClaims()),
		"not a JWT":                "abc",
	}
	// A valid ML-DSA-44 token with another payload spliced in.
	p := strings.Split(pqToken, ".")
	other := goodClaims()
	other["sub"] = "usr_eu_2"
	refused["ML-DSA payload swapped"] = p[0] + "." + b64(mustJSON(t, other)) + "." + p[2]
	// ... and with a cut signature.
	refused["ML-DSA short signature"] = p[0] + "." + p[1] + "." + p[2][:100]
	e := strings.Split(edToken, ".")
	refused["EdDSA payload swapped"] = e[0] + "." + b64(mustJSON(t, other)) + "." + e[2]

	for _, c := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"expired", func(m map[string]any) { m["exp"] = time.Now().Unix() - 3600 }},
		{"no exp", func(m map[string]any) { delete(m, "exp") }},
		{"wrong issuer", func(m map[string]any) { m["iss"] = "https://evil.example" }},
		{"no sub", func(m map[string]any) { delete(m, "sub") }},
	} {
		m := goodClaims()
		c.change(m)
		refused["EdDSA "+c.name] = signEd(t, edPriv, map[string]any{"alg": "EdDSA", "kid": "eu-v1"}, m)
		refused["ML-DSA "+c.name] = signMLDSA(t, fx, map[string]any{"alg": "ML-DSA-44", "kid": pqKid}, m)
	}
	for name, token := range refused {
		if _, err := foxlogin.VerifyToken(ctx, token, opts); err == nil {
			t.Errorf("%s: accepted", name)
		} else {
			var fe *foxlogin.Error
			if !asFox(err, &fe) || fe.Code != "invalid_token" || fe.Status != 401 {
				t.Errorf("%s: err = %v", name, err)
			}
		}
	}

	// The application's algorithm pinned: a token with the other algorithm is refused even
	// though its key is in the key set (no downgrade to the region's Ed25519 key).
	pinned := foxlogin.VerifyOptions{Keys: keys, Algorithm: foxlogin.AlgMLDSA44, MultiApp: true}
	if _, err := foxlogin.VerifyToken(ctx, pqToken, pinned); err != nil {
		t.Fatalf("pinned ML-DSA-44: %v", err)
	}
	_, err = foxlogin.VerifyToken(ctx, edToken, pinned)
	assertFoxError(t, err, "invalid_token")
	_, err = foxlogin.VerifyToken(ctx, pqToken, foxlogin.VerifyOptions{Keys: keys, Algorithm: foxlogin.AlgEdDSA})
	assertFoxError(t, err, "invalid_token")
	_, err = foxlogin.VerifyToken(ctx, edToken, foxlogin.VerifyOptions{Keys: keys, Algorithm: "RS256"})
	assertCodeStatus(t, err, "invalid_option", 0)

	// Another application's token, with either algorithm.
	_, err = foxlogin.VerifyToken(ctx, pqToken, foxlogin.VerifyOptions{Keys: keys, ApplicationID: "app_other"})
	assertFoxError(t, err, "wrong_application")
	_, err = foxlogin.VerifyToken(ctx, edToken, foxlogin.VerifyOptions{Keys: keys, ApplicationID: "app_other"})
	assertFoxError(t, err, "wrong_application")

	// A source that only knows Ed25519 keys (NewStaticKeySource) never accepts ML-DSA-44.
	edOnly := foxlogin.NewStaticKeySource(map[string]ed25519.PublicKey{pqKid: edPub})
	_, err = foxlogin.VerifyToken(ctx, pqToken, foxlogin.VerifyOptions{Keys: edOnly})
	assertFoxError(t, err, "invalid_token")
}

// assertCodeStatus checks the code and the status of a *foxlogin.Error (status 0: raised
// before anything was sent).
func assertCodeStatus(t *testing.T, err error, code string, status int) {
	t.Helper()
	var fe *foxlogin.Error
	if !asFox(err, &fe) {
		t.Fatalf("expected *foxlogin.Error with code %q, got %T: %v", code, err, err)
	}
	if fe.Code != code || fe.Status != status {
		t.Fatalf("error = %s/%d, want %s/%d (%v)", fe.Code, fe.Status, code, status, err)
	}
}

func asFox(err error, target **foxlogin.Error) bool {
	fe, ok := err.(*foxlogin.Error)
	if ok {
		*target = fe
	}
	return ok
}

func TestJWKSKeySourceReadsBothKeyTypesAndRefetchesOnceForAnUnknownKid(t *testing.T) {
	fx := loadRFC9964(t)
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	var mu sync.Mutex
	fetches := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetches++
		mu.Unlock()
		writeJSON(w, 200, map[string]any{"keys": []map[string]any{
			{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": "eu-v1", "x": b64(edPub)},
			{"kty": "AKP", "alg": "ML-DSA-44", "kid": fx.JWK["kid"], "pub": fx.JWK["pub"]},
			// Keys the SDK does not understand are skipped, not trusted.
			{"kty": "RSA", "alg": "RS256", "kid": "rsa-1", "n": "AQAB", "e": "AQAB"},
			{"kty": "AKP", "alg": "ML-DSA-65", "kid": "pq-65", "pub": fx.JWK["pub"]},
			{"kty": "AKP", "alg": "ML-DSA-44", "kid": "pq-short", "pub": "AAAA"},
		}})
	}))
	defer srv.Close()
	count := func() int { mu.Lock(); defer mu.Unlock(); return fetches }

	keys := foxlogin.NewJWKSKeySource(srv.URL)
	opts := foxlogin.VerifyOptions{Keys: keys, MultiApp: true}
	ctx := context.Background()
	pqKid := fx.JWK["kid"].(string)

	if _, err := foxlogin.VerifyToken(ctx, signMLDSA(t, fx, map[string]any{"alg": "ML-DSA-44", "kid": pqKid}, goodClaims()), opts); err != nil {
		t.Fatalf("ML-DSA-44 token over JWKS: %v", err)
	}
	if _, err := foxlogin.VerifyToken(ctx, signEd(t, edPriv, map[string]any{"alg": "EdDSA", "kid": "eu-v1"}, goodClaims()), opts); err != nil {
		t.Fatalf("EdDSA token over JWKS: %v", err)
	}
	if count() != 1 {
		t.Fatalf("fetches = %d, want 1 (cached)", count())
	}

	unknown := func(kid string) {
		t.Helper()
		_, err := foxlogin.VerifyToken(ctx, signEd(t, edPriv, map[string]any{"alg": "EdDSA", "kid": kid}, goodClaims()), opts)
		assertFoxError(t, err, "invalid_token")
	}
	// Just fetched: unknown kids (and keys the SDK skipped) do not cause another fetch.
	for _, kid := range []string{"rsa-1", "pq-65", "pq-short", "gone"} {
		unknown(kid)
	}
	if count() != 1 {
		t.Fatalf("fetches = %d, want 1 (cooldown)", count())
	}
	// 31 seconds later an unknown kid refetches once, then the cooldown holds again.
	foxlogin.AgeJWKSCache(keys, 31*time.Second)
	unknown("gone")
	unknown("rsa-1")
	if count() != 2 {
		t.Fatalf("fetches = %d, want 2", count())
	}
}

func TestRequireFreshAuth(t *testing.T) {
	now := time.Now().Unix()
	factorOf := func(err error) string {
		t.Helper()
		var fe *foxlogin.Error
		if !asFox(err, &fe) || fe.Code != "step_up_required" || fe.Status != 403 {
			t.Fatalf("err = %v", err)
		}
		f, _ := fe.Details["factor"].(string)
		return f
	}
	fresh := &foxlogin.SessionClaims{AuthTime: now - 60, MFA: true, MFATime: now - 60, AMR: []string{"pwd", "otp"}}
	if err := foxlogin.RequireFreshAuth(fresh, foxlogin.FreshAuthOptions{MaxAge: 5 * time.Minute, MFA: true, MFAMaxAge: 5 * time.Minute}); err != nil {
		t.Fatalf("fresh claims refused: %v", err)
	}
	if err := foxlogin.RequireFreshAuth(fresh, foxlogin.FreshAuthOptions{}); err != nil {
		t.Fatal(err)
	}
	old := &foxlogin.SessionClaims{AuthTime: now - 3600, MFA: true, MFATime: now - 3600}
	if f := factorOf(foxlogin.RequireFreshAuth(old, foxlogin.FreshAuthOptions{MaxAge: 5 * time.Minute})); f != "password" {
		t.Fatalf("factor = %q", f)
	}
	if f := factorOf(foxlogin.RequireFreshAuth(old, foxlogin.FreshAuthOptions{MFAMaxAge: 5 * time.Minute})); f != "mfa" {
		t.Fatalf("factor = %q", f)
	}
	if err := foxlogin.RequireFreshAuth(old, foxlogin.FreshAuthOptions{MFA: true}); err != nil {
		t.Fatal(err)
	}
	noMfa := &foxlogin.SessionClaims{AuthTime: now - 10}
	if f := factorOf(foxlogin.RequireFreshAuth(noMfa, foxlogin.FreshAuthOptions{MFA: true})); f != "mfa" {
		t.Fatalf("factor = %q", f)
	}
	// A token from before the claims existed carries no auth_time: not fresh.
	if f := factorOf(foxlogin.RequireFreshAuth(&foxlogin.SessionClaims{}, foxlogin.FreshAuthOptions{MaxAge: time.Hour})); f != "password" {
		t.Fatalf("factor = %q", f)
	}
	if f := factorOf(foxlogin.RequireFreshAuth(nil, foxlogin.FreshAuthOptions{MaxAge: time.Hour})); f != "password" {
		t.Fatalf("factor = %q", f)
	}
}

// recorded is one request a test server saw.
type recorded struct {
	Method, Host, Path, Query, Auth, Key string
	Body                                 map[string]any
	RawBody                              string
}

type recorder struct {
	mu    sync.Mutex
	calls []recorded
}

func (r *recorder) add(req *http.Request) recorded {
	raw, _ := io.ReadAll(req.Body)
	c := recorded{Method: req.Method, Host: req.Host, Path: req.URL.Path, Query: req.URL.RawQuery,
		Auth: req.Header.Get("Authorization"), Key: req.Header.Get("X-Fox-Publishable-Key"), RawBody: string(raw)}
	_ = json.Unmarshal(raw, &c.Body)
	r.mu.Lock()
	r.calls = append(r.calls, c)
	r.mu.Unlock()
	return c
}

// last returns the last request to path.
func (r *recorder) last(t *testing.T, path string) recorded {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := len(r.calls) - 1; i >= 0; i-- {
		if r.calls[i].Path == path {
			return r.calls[i]
		}
	}
	t.Fatalf("no request to %s; got %+v", path, r.calls)
	return recorded{}
}

func fail(w http.ResponseWriter, status int, code string, details map[string]any) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": code, "message": code, "details": details}})
}

// newFlowServer answers the 0.10 endpoints of one region and records every request.
func newFlowServer(t *testing.T) (*httptest.Server, *recorder) {
	t.Helper()
	rec := &recorder{}
	u := testUser()
	passkey := map[string]any{"id": "pk_1", "name": "MacBook", "backed_up": true, "created_at": "2026-12-01T00:00:00Z", "last_used_at": nil}
	challenge := map[string]any{"passkey_token": "pkt_1", "options": map[string]any{"publicKey": map[string]any{"challenge": "abc"}}, "expires_in": 300}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := rec.add(r)
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/client/app":
			writeJSON(w, 200, map[string]any{
				"sign_in":        map[string]any{"password": true, "email_code": true, "magic_link": true},
				"sign_up":        map[string]any{"mode": "invitation_only"},
				"password_reset": map[string]any{"method": "link"},
				"passkeys":       map[string]any{"enabled": true, "rp_id": "example.com"},
				"providers":      map[string]any{"google": map[string]any{"enabled": true}, "github": map[string]any{"enabled": true}},
			})
		case "POST /v1/client/locate":
			writeJSON(w, 200, map[string]any{"region": "EU", "host": "http://" + r.Host})
		case "POST /v1/client/sign_up/start":
			writeJSON(w, 202, map[string]any{"status": "verification_sent"})
		case "POST /v1/client/sign_up/code":
			if c.Body["code"] != "123456" {
				fail(w, 400, "invalid_code", nil)
				return
			}
			writeJSON(w, 200, map[string]any{"status": "code_valid"})
		case "POST /v1/client/sign_up/complete":
			writeJSON(w, 200, session(1, u))
		case "POST /v1/client/sign_in":
			if c.Body["password"] == "needs-mfa" {
				writeJSON(w, 200, map[string]any{"status": "mfa_required", "mfa_token": "mfa_1", "factors": []string{"totp", "sms", "passkey"}})
				return
			}
			writeJSON(w, 200, session(1, u))
		case "POST /v1/client/sign_in/mfa":
			writeJSON(w, 200, session(2, u))
		case "POST /v1/client/sign_in/mfa/sms":
			writeJSON(w, 200, map[string]any{"status": "code_sent"})
		case "POST /v1/client/password_reset":
			if _, ok := c.Body["redirect_url"]; ok {
				writeJSON(w, 202, map[string]any{"status": "link_sent"})
			} else {
				writeJSON(w, 202, map[string]any{"status": "code_sent"})
			}
		case "POST /v1/client/password_reset/link/check":
			writeJSON(w, 200, map[string]any{"status": "valid"})
		case "POST /v1/client/password_reset/link/confirm":
			writeJSON(w, 200, session(3, u))
		case "POST /v1/client/step_up":
			if c.Body["password"] == "wrong" {
				fail(w, 401, "invalid_credentials", nil)
				return
			}
			writeJSON(w, 200, map[string]any{"session_id": "ses_1", "access_token": "at_fresh", "token_type": "Bearer", "expires_in": 600,
				"auth_time": 1765000000, "amr": []string{"pwd"}, "mfa": false})
		case "POST /v1/client/invitations/lookup":
			writeJSON(w, 200, map[string]any{"status": "pending", "application": map[string]any{"id": "app_1", "name": "Anka"},
				"email": "new@b.com", "country": "DE", "name": nil, "profile": map[string]any{}, "inviter_name": "Ece",
				"labels": map[string]string{"team": "a"}, "redirect_url": nil, "expires_at": "2026-12-20T00:00:00Z",
				"password": map[string]any{"allowed": true, "required": true}, "user_fields": map[string]any{"fields": map[string]any{}, "custom": []any{}}})
		case "POST /v1/client/invitations/accept":
			writeJSON(w, 200, session(4, u))
		case "POST /v1/client/sign_in/magic_link":
			writeJSON(w, 202, map[string]any{"status": "link_sent"})
		case "POST /v1/client/sign_in/magic_link/verify":
			writeJSON(w, 200, session(5, u))
		case "POST /v1/client/mfa/sms/setup", "POST /v1/client/mfa/sms/send":
			writeJSON(w, 200, map[string]any{"status": "code_sent"})
		case "POST /v1/client/mfa/sms/enable":
			writeJSON(w, 200, map[string]any{"factor": "sms", "phone": "+905551112233"})
		case "POST /v1/client/mfa/sms/remove":
			w.WriteHeader(204)
		case "POST /v1/client/passkeys/register/start", "POST /v1/client/sign_in/passkey", "POST /v1/client/sign_in/mfa/passkey":
			writeJSON(w, 200, challenge)
		case "POST /v1/client/passkeys/register/finish":
			writeJSON(w, 201, passkey)
		case "GET /v1/client/passkeys":
			writeJSON(w, 200, map[string]any{"data": []any{passkey}})
		case "PATCH /v1/client/passkeys/pk_1":
			renamed := map[string]any{}
			for k, v := range passkey {
				renamed[k] = v
			}
			renamed["name"] = c.Body["name"]
			writeJSON(w, 200, renamed)
		case "DELETE /v1/client/passkeys/pk_1":
			w.WriteHeader(204)
		case "POST /v1/client/sign_in/passkey/verify":
			writeJSON(w, 200, session(6, u))
		case "POST /v1/client/sign_in/mfa/passkey/verify":
			writeJSON(w, 200, session(7, u))
		case "POST /v1/client/hosted/token":
			if c.Body["code_verifier"] == "bad" {
				fail(w, 400, "invalid_grant", map[string]any{"reason": "pkce_mismatch"})
				return
			}
			writeJSON(w, 200, session(8, u))
		default:
			fail(w, 404, "not_found", nil)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, rec
}

func newFlowClient(t *testing.T, srv *httptest.Server) *foxlogin.Client {
	t.Helper()
	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func wantToken(t *testing.T, c *foxlogin.Client, want string) {
	t.Helper()
	if token, err := c.GetToken(context.Background()); err != nil || token != want {
		t.Fatalf("token = %q, err = %v; want %q", token, err, want)
	}
}

func TestSignUpInStepsAndPasswordResetByLink(t *testing.T) {
	srv, rec := newFlowServer(t)
	c := newFlowClient(t, srv)
	ctx := context.Background()

	_, err := c.StartSignUp(ctx, foxlogin.StartSignUpInput{Email: "not-an-email", Country: "DE"})
	assertCodeStatus(t, err, "invalid_email", 0)

	r, err := c.StartSignUp(ctx, foxlogin.StartSignUpInput{Email: "new@b.com", Country: "DE"})
	if err != nil || r.Status != "verification_sent" {
		t.Fatalf("StartSignUp = %+v, %v", r, err)
	}
	if got := rec.last(t, "/v1/client/sign_up/start"); got.Body["email"] != "new@b.com" || got.Body["country"] != "DE" || got.Key != "pk_live_eu_x" {
		t.Fatalf("start = %+v", got)
	}
	_, err = c.CheckSignUpCode(ctx, foxlogin.CheckSignUpCodeInput{Email: "new@b.com", Code: "000000"})
	assertCodeStatus(t, err, "invalid_code", 400)
	if r, err = c.CheckSignUpCode(ctx, foxlogin.CheckSignUpCodeInput{Email: "new@b.com", Code: "123456"}); err != nil || r.Status != "code_valid" {
		t.Fatalf("CheckSignUpCode = %+v, %v", r, err)
	}
	if c.State().SignedIn {
		t.Fatal("signed in before the last step")
	}
	res, err := c.CompleteSignUp(ctx, foxlogin.CompleteSignUpInput{Email: "new@b.com", Code: "123456", Password: "correct horse battery", Name: "Ece", Profile: map[string]any{"username": "ece"}})
	if err != nil || res.User == nil || res.User.ID != "usr_eu_1" {
		t.Fatalf("CompleteSignUp = %+v, %v", res, err)
	}
	got := rec.last(t, "/v1/client/sign_up/complete")
	if got.Body["code"] != "123456" || got.Body["password"] != "correct horse battery" || got.Body["name"] != "Ece" || got.Body["profile"].(map[string]any)["username"] != "ece" {
		t.Fatalf("complete = %+v", got)
	}
	wantToken(t, c, "at1")

	// Without Name and Profile, neither is sent.
	c2 := newFlowClient(t, srv)
	if _, err := c2.CompleteSignUp(ctx, foxlogin.CompleteSignUpInput{Email: "new@b.com", Code: "123456", Password: "correct horse battery"}); err != nil {
		t.Fatal(err)
	}
	got = rec.last(t, "/v1/client/sign_up/complete")
	if _, ok := got.Body["name"]; ok {
		t.Fatalf("name sent: %+v", got.Body)
	}
	if _, ok := got.Body["profile"]; ok {
		t.Fatalf("profile sent: %+v", got.Body)
	}

	// Password reset: code by default, a link when a page of yours is named.
	if r, err = c2.StartPasswordReset(ctx, foxlogin.StartPasswordResetInput{Email: "a@b.com"}); err != nil || r.Status != "code_sent" {
		t.Fatalf("StartPasswordReset = %+v, %v", r, err)
	}
	if _, ok := rec.last(t, "/v1/client/password_reset").Body["redirect_url"]; ok {
		t.Fatal("redirect_url sent without being given")
	}
	if r, err = c2.StartPasswordReset(ctx, foxlogin.StartPasswordResetInput{Email: "a@b.com", RedirectURL: "https://app.example/reset"}); err != nil || r.Status != "link_sent" {
		t.Fatalf("StartPasswordReset(link) = %+v, %v", r, err)
	}
	if got := rec.last(t, "/v1/client/password_reset"); got.Body["redirect_url"] != "https://app.example/reset" {
		t.Fatalf("reset = %+v", got)
	}
	if r, err = c2.CheckPasswordResetLink(ctx, "prt_abc"); err != nil || r.Status != "valid" {
		t.Fatalf("CheckPasswordResetLink = %+v, %v", r, err)
	}
	c3 := newFlowClient(t, srv)
	res, err = c3.ConfirmPasswordResetLink(ctx, foxlogin.ConfirmPasswordResetLinkInput{Token: "prt_abc", Password: "new password 123"})
	if err != nil || res.User == nil {
		t.Fatalf("ConfirmPasswordResetLink = %+v, %v", res, err)
	}
	if got := rec.last(t, "/v1/client/password_reset/link/confirm"); got.Body["token"] != "prt_abc" || got.Body["password"] != "new password 123" {
		t.Fatalf("confirm = %+v", got)
	}
	wantToken(t, c3, "at3")
}

func TestStepUpReplacesTheAccessTokenAndKeepsTheRefreshToken(t *testing.T) {
	srv, rec := newFlowServer(t)
	storage := foxlogin.NewMemoryStorage()
	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: srv.URL, Storage: storage})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	_, err = c.StepUp(ctx, foxlogin.StepUpInput{Password: "pw"})
	assertCodeStatus(t, err, "signed_out", 401)

	if _, err := c.SignIn(ctx, foxlogin.SignInInput{Email: "a@b.com", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	_, err = c.StepUp(ctx, foxlogin.StepUpInput{})
	assertCodeStatus(t, err, "invalid_field", 0)
	_, err = c.StepUp(ctx, foxlogin.StepUpInput{Password: "pw", Code: "123456"})
	assertCodeStatus(t, err, "invalid_field", 0)
	_, err = c.StepUp(ctx, foxlogin.StepUpInput{Password: "wrong"})
	assertCodeStatus(t, err, "invalid_credentials", 401)
	wantToken(t, c, "at1")

	out, err := c.StepUp(ctx, foxlogin.StepUpInput{Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if out.AuthTime != 1765000000 || len(out.AMR) != 1 || out.AMR[0] != "pwd" || out.MFA {
		t.Fatalf("StepUp = %+v", out)
	}
	got := rec.last(t, "/v1/client/step_up")
	if got.Auth != "Bearer at1" || got.Body["password"] != "pw" || len(got.Body) != 1 {
		t.Fatalf("step_up = %+v", got)
	}
	wantToken(t, c, "at_fresh")

	if _, err := c.StepUp(ctx, foxlogin.StepUpInput{Code: "123456"}); err != nil {
		t.Fatal(err)
	}
	if got := rec.last(t, "/v1/client/step_up"); got.Body["code"] != "123456" || len(got.Body) != 1 || got.Auth != "Bearer at_fresh" {
		t.Fatalf("step_up(code) = %+v", got)
	}

	// What is stored: the new access token, the same refresh token, the session id.
	raw, ok, err := storage.Get(ctx, "foxlogin:pk_live_eu_x")
	if err != nil || !ok {
		t.Fatalf("stored session: ok=%v err=%v", ok, err)
	}
	if !strings.Contains(raw, "at_fresh") || !strings.Contains(raw, "rt1") || !strings.Contains(raw, "ses_1") {
		t.Fatalf("stored session = %s", raw)
	}
}

func TestInvitationsLookupAndAcceptAtTheTokensRegion(t *testing.T) {
	trUser := testUser()
	trUser.ID, trUser.Region = "usr_tr_1", "TR"
	var bodies sync.Map
	rt := &regionTransport{handler: func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodies.Store(r.Host+r.URL.Path, body)
		atTR := strings.HasPrefix(r.Host, "tr.")
		switch r.URL.Path {
		case "/v1/client/app":
			writeJSON(w, 200, map[string]any{})
		case "/v1/client/invitations/lookup":
			if !atTR {
				fail(w, 409, "wrong_region", map[string]any{"region": "TR", "host": "https://tr.auth.foxlogin.app"})
				return
			}
			writeJSON(w, 200, map[string]any{"status": "pending", "application": map[string]any{"id": "app_1", "name": "Anka"},
				"email": "ayse@anka.com.tr", "country": "TR", "password": map[string]any{"allowed": true, "required": false}})
		case "/v1/client/invitations/accept":
			if !atTR {
				fail(w, 409, "wrong_region", map[string]any{"region": "TR", "host": "https://tr.auth.foxlogin.app"})
				return
			}
			writeJSON(w, 200, session(9, trUser))
		default:
			fail(w, 404, "not_found", nil)
		}
	}}
	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: &http.Client{Transport: rt}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// The token names its region: the call goes straight there.
	info, err := c.LookupInvitation(ctx, "fit_tr_abc")
	if err != nil {
		t.Fatal(err)
	}
	if info.Application.Name != "Anka" || info.Email != "ayse@anka.com.tr" || !info.Password.Allowed || info.Password.Required {
		t.Fatalf("info = %+v", info)
	}
	if !rt.called("tr.auth.foxlogin.app/v1/client/invitations/lookup") || rt.called("eu.auth.foxlogin.app/v1/client/invitations/lookup") {
		t.Fatalf("calls = %v", rt.calls)
	}

	// A token that names none starts at the entry region and follows one wrong_region answer.
	if _, err := c.LookupInvitation(ctx, "opaque"); err != nil {
		t.Fatal(err)
	}
	if !rt.called("eu.auth.foxlogin.app/v1/client/invitations/lookup") {
		t.Fatalf("calls = %v", rt.calls)
	}

	_, err = c.AcceptInvitation(ctx, foxlogin.AcceptInvitationInput{Token: "fit_tr_abc", Profile: map[string]any{"phone": "12"}})
	assertCodeStatus(t, err, "invalid_field", 0)

	res, err := c.AcceptInvitation(ctx, foxlogin.AcceptInvitationInput{Token: "fit_tr_abc", Password: "correct horse battery", Name: "Ayse"})
	if err != nil || res.User == nil || res.User.ID != "usr_tr_1" {
		t.Fatalf("AcceptInvitation = %+v, %v", res, err)
	}
	b, _ := bodies.Load("tr.auth.foxlogin.app/v1/client/invitations/accept")
	body := b.(map[string]any)
	if body["token"] != "fit_tr_abc" || body["password"] != "correct horse battery" || body["name"] != "Ayse" {
		t.Fatalf("accept body = %v", body)
	}
	if _, ok := body["profile"]; ok {
		t.Fatalf("profile sent: %v", body)
	}
	wantToken(t, c, "at9")

	c2, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: &http.Client{Transport: rt}})
	if res, err = c2.AcceptInvitation(ctx, foxlogin.AcceptInvitationInput{Token: "opaque"}); err != nil || res.User == nil {
		t.Fatalf("AcceptInvitation(wrong region) = %+v, %v", res, err)
	}
	b, _ = bodies.Load("tr.auth.foxlogin.app/v1/client/invitations/accept")
	if body = b.(map[string]any); len(body) != 1 {
		t.Fatalf("accept body = %v", body)
	}
}

func TestProvidersMagicLinkAndSmsSecondFactor(t *testing.T) {
	srv, rec := newFlowServer(t)
	c := newFlowClient(t, srv)
	ctx := context.Background()

	cfg, err := c.GetAppConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.SignIn.MagicLink || cfg.SignUp == nil || cfg.SignUp.Mode != "invitation_only" || cfg.PasswordReset == nil || cfg.PasswordReset.Method != "link" ||
		cfg.Passkeys == nil || !cfg.Passkeys.Enabled || cfg.Passkeys.RPID != "example.com" || !cfg.Providers.GitHub.Enabled || cfg.Providers.Apple.Enabled {
		t.Fatalf("config = %+v", cfg)
	}

	for _, p := range []string{"google", "microsoft", "github", "apple"} {
		raw, err := c.OAuthSignInURL(foxlogin.OAuthSignInURLInput{Provider: p, RedirectURI: "https://app.example/cb", State: "s1", Country: "TR"})
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		if !strings.HasPrefix(raw, srv.URL+"/v1/oauth/"+p+"/start?") || q.Get("publishable_key") != "pk_live_eu_x" ||
			q.Get("redirect_uri") != "https://app.example/cb" || q.Get("state") != "s1" || q.Get("country") != "TR" {
			t.Fatalf("%s url = %s", p, raw)
		}
	}
	if raw, err := c.OAuthSignInURL(foxlogin.OAuthSignInURLInput{Provider: "github", RedirectURI: "https://app.example/cb"}); err != nil || !strings.Contains(raw, "state=") || strings.Contains(raw, "country=") {
		t.Fatalf("url = %s, %v", raw, err)
	}
	_, err = c.OAuthSignInURL(foxlogin.OAuthSignInURLInput{Provider: "../admin", RedirectURI: "https://app.example/cb"})
	assertCodeStatus(t, err, "invalid_provider", 0)

	// A provider error returned to the page.
	_, err = c.HandleRedirect(ctx, url.Values{"fox_error": {"access_denied"}}, "s1")
	if err == nil {
		t.Fatal("fox_error accepted")
	}

	// Magic link.
	r, err := c.SendMagicLink(ctx, foxlogin.SendMagicLinkInput{Email: "a@b.com", RedirectURI: "https://app.example/cb"})
	if err != nil || r.Status != "link_sent" {
		t.Fatalf("SendMagicLink = %+v, %v", r, err)
	}
	if got := rec.last(t, "/v1/client/sign_in/magic_link"); got.Body["email"] != "a@b.com" || got.Body["redirect_uri"] != "https://app.example/cb" || len(got.Body) != 3 {
		t.Fatalf("magic_link = %+v", got)
	}
	// A client that did not ask has no verifier: the token is sent alone and the server decides
	// (see magiclink_test.go for link_other_browser).
	c2, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: srv.URL, RegionHosts: map[string]string{"EU": srv.URL}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := c2.HandleRedirect(ctx, url.Values{"fox_magic": {"fml_abc"}, "fox_region": {"eu"}}, "")
	if err != nil || out == nil || out.SignIn == nil || out.SignIn.User == nil {
		t.Fatalf("HandleRedirect(magic) = %+v, %v", out, err)
	}
	if got := rec.last(t, "/v1/client/sign_in/magic_link/verify"); got.Body["token"] != "fml_abc" || len(got.Body) != 1 {
		t.Fatalf("verify = %+v", got)
	}
	wantToken(t, c2, "at5")

	// SMS as the second factor of a sign-in.
	c3 := newFlowClient(t, srv)
	res, err := c3.SignIn(ctx, foxlogin.SignInInput{Email: "a@b.com", Password: "needs-mfa"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.MFARequired || strings.Join(res.Factors, ",") != "totp,sms,passkey" {
		t.Fatalf("result = %+v", res)
	}
	if r, err = c3.SendMfaSmsCode(ctx, res.MFAToken); err != nil || r.Status != "code_sent" {
		t.Fatalf("SendMfaSmsCode = %+v, %v", r, err)
	}
	if got := rec.last(t, "/v1/client/sign_in/mfa/sms"); got.Body["mfa_token"] != "mfa_1" {
		t.Fatalf("mfa/sms = %+v", got)
	}
	if _, err := c3.VerifyMfa(ctx, foxlogin.VerifyMfaInput{MFAToken: res.MFAToken, Code: "123456", Factor: "sms"}); err != nil {
		t.Fatal(err)
	}
	if got := rec.last(t, "/v1/client/sign_in/mfa"); got.Body["factor"] != "sms" || got.Body["code"] != "123456" {
		t.Fatalf("mfa = %+v", got)
	}
	wantToken(t, c3, "at2")

	// Without Factor, the field is not sent (older servers).
	c4 := newFlowClient(t, srv)
	res, _ = c4.SignIn(ctx, foxlogin.SignInInput{Email: "a@b.com", Password: "needs-mfa"})
	if _, err := c4.VerifyMfa(ctx, foxlogin.VerifyMfaInput{MFAToken: res.MFAToken, Code: "123456"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := rec.last(t, "/v1/client/sign_in/mfa").Body["factor"]; ok {
		t.Fatal("factor sent without being given")
	}

	// Managing the SMS factor of the signed-in user.
	_, err = c3.SetupSmsMfa(ctx, foxlogin.SetupSmsMfaInput{Phone: "12"})
	assertCodeStatus(t, err, "invalid_field", 0)
	if r, err = c3.SetupSmsMfa(ctx, foxlogin.SetupSmsMfaInput{Phone: "+90 555 111 22 33"}); err != nil || r.Status != "code_sent" {
		t.Fatalf("SetupSmsMfa = %+v, %v", r, err)
	}
	if got := rec.last(t, "/v1/client/mfa/sms/setup"); got.Body["phone"] != "+905551112233" || got.Auth != "Bearer at2" {
		t.Fatalf("setup = %+v", got)
	}
	enabled, err := c3.EnableSmsMfa(ctx, foxlogin.EnableSmsMfaInput{Code: "123456"})
	if err != nil || enabled.Factor != "sms" || enabled.Phone != "+905551112233" || enabled.User != nil {
		t.Fatalf("EnableSmsMfa = %+v, %v", enabled, err)
	}
	if r, err = c3.SendSmsMfaCode(ctx); err != nil || r.Status != "code_sent" {
		t.Fatalf("SendSmsMfaCode = %+v, %v", r, err)
	}
	if err := c3.RemoveSmsMfa(ctx, "654321"); err != nil {
		t.Fatal(err)
	}
	if got := rec.last(t, "/v1/client/mfa/sms/remove"); got.Body["code"] != "654321" || got.Auth != "Bearer at2" {
		t.Fatalf("remove = %+v", got)
	}
}

func TestPasskeys(t *testing.T) {
	srv, rec := newFlowServer(t)
	c := newFlowClient(t, srv)
	ctx := context.Background()
	credential := json.RawMessage(`{"id":"cred_1","type":"public-key","response":{"clientDataJSON":"e30"}}`)

	_, err := c.StartPasskeyRegistration(ctx)
	assertCodeStatus(t, err, "signed_out", 401)
	_, err = c.ListPasskeys(ctx)
	assertCodeStatus(t, err, "signed_out", 401)

	// Sign in with a passkey, no email typed.
	ch, err := c.StartPasskeySignIn(ctx)
	if err != nil || ch.PasskeyToken != "pkt_1" || ch.ExpiresIn != 300 || !strings.Contains(string(ch.Options), `"publicKey"`) {
		t.Fatalf("StartPasskeySignIn = %+v, %v", ch, err)
	}
	if got := rec.last(t, "/v1/client/sign_in/passkey"); got.RawBody != "" || got.Key != "pk_live_eu_x" {
		t.Fatalf("sign_in/passkey = %+v", got)
	}
	res, err := c.FinishPasskeySignIn(ctx, foxlogin.FinishPasskeyInput{PasskeyToken: ch.PasskeyToken, Credential: credential})
	if err != nil || res.User == nil {
		t.Fatalf("FinishPasskeySignIn = %+v, %v", res, err)
	}
	got := rec.last(t, "/v1/client/sign_in/passkey/verify")
	if got.Body["passkey_token"] != "pkt_1" || got.Body["credential"].(map[string]any)["id"] != "cred_1" {
		t.Fatalf("verify = %+v", got)
	}
	wantToken(t, c, "at6")

	// Add, list, rename, delete.
	if ch, err = c.StartPasskeyRegistration(ctx); err != nil || ch.PasskeyToken != "pkt_1" {
		t.Fatalf("StartPasskeyRegistration = %+v, %v", ch, err)
	}
	if got := rec.last(t, "/v1/client/passkeys/register/start"); got.RawBody != "" || got.Auth != "Bearer at6" {
		t.Fatalf("register/start = %+v", got)
	}
	pk, err := c.FinishPasskeyRegistration(ctx, foxlogin.FinishPasskeyRegistrationInput{PasskeyToken: "pkt_1", Credential: map[string]any{"id": "cred_2"}, Name: "MacBook"})
	if err != nil || pk.ID != "pk_1" || !pk.BackedUp || pk.LastUsedAt != nil {
		t.Fatalf("FinishPasskeyRegistration = %+v, %v", pk, err)
	}
	if got := rec.last(t, "/v1/client/passkeys/register/finish"); got.Body["name"] != "MacBook" || got.Body["credential"].(map[string]any)["id"] != "cred_2" {
		t.Fatalf("register/finish = %+v", got)
	}
	list, err := c.ListPasskeys(ctx)
	if err != nil || len(list) != 1 || list[0].Name != "MacBook" {
		t.Fatalf("ListPasskeys = %+v, %v", list, err)
	}
	if pk, err = c.RenamePasskey(ctx, "pk_1", "Work laptop"); err != nil || pk.Name != "Work laptop" {
		t.Fatalf("RenamePasskey = %+v, %v", pk, err)
	}
	if got := rec.last(t, "/v1/client/passkeys/pk_1"); got.Method != http.MethodPatch || got.Body["name"] != "Work laptop" {
		t.Fatalf("rename = %+v", got)
	}
	if err := c.DeletePasskey(ctx, "pk_1"); err != nil {
		t.Fatal(err)
	}
	if got := rec.last(t, "/v1/client/passkeys/pk_1"); got.Method != http.MethodDelete || got.Auth != "Bearer at6" {
		t.Fatalf("delete = %+v", got)
	}

	// The passkey as the second factor.
	c2 := newFlowClient(t, srv)
	sr, err := c2.SignIn(ctx, foxlogin.SignInInput{Email: "a@b.com", Password: "needs-mfa"})
	if err != nil {
		t.Fatal(err)
	}
	if ch, err = c2.StartPasskeyMfa(ctx, sr.MFAToken); err != nil || ch.PasskeyToken != "pkt_1" {
		t.Fatalf("StartPasskeyMfa = %+v, %v", ch, err)
	}
	if got := rec.last(t, "/v1/client/sign_in/mfa/passkey"); got.Body["mfa_token"] != "mfa_1" {
		t.Fatalf("mfa/passkey = %+v", got)
	}
	user, err := c2.FinishPasskeyMfa(ctx, foxlogin.FinishPasskeyMfaInput{MFAToken: sr.MFAToken, PasskeyToken: ch.PasskeyToken, Credential: credential})
	if err != nil || user.ID != "usr_eu_1" {
		t.Fatalf("FinishPasskeyMfa = %+v, %v", user, err)
	}
	got = rec.last(t, "/v1/client/sign_in/mfa/passkey/verify")
	if got.Body["mfa_token"] != "mfa_1" || got.Body["passkey_token"] != "pkt_1" || got.Body["credential"] == nil {
		t.Fatalf("mfa/passkey/verify = %+v", got)
	}
	wantToken(t, c2, "at7")
}

func TestHostedPages(t *testing.T) {
	srv, rec := newFlowServer(t)
	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: srv.URL, RegionHosts: map[string]string{"EU": srv.URL}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	pkce, err := foxlogin.NewPKCE()
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(pkce.CodeVerifier))
	if len(pkce.CodeVerifier) != 43 || pkce.CodeChallenge != b64(sum[:]) {
		t.Fatalf("pkce = %+v", pkce)
	}
	if again, _ := foxlogin.NewPKCE(); again.CodeVerifier == pkce.CodeVerifier {
		t.Fatal("two PKCE pairs are equal")
	}

	raw, err := c.HostedSignInURL(foxlogin.HostedSignInURLInput{RedirectURI: "https://app.example/cb", State: "s1", CodeChallenge: pkce.CodeChallenge, Locale: "tr"})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	q := u.Query()
	if !strings.HasPrefix(raw, srv.URL+"/hosted/sign-in?") || q.Get("publishable_key") != "pk_live_eu_x" || q.Get("redirect_uri") != "https://app.example/cb" ||
		q.Get("state") != "s1" || q.Get("code_challenge") != pkce.CodeChallenge || q.Get("code_challenge_method") != "S256" || q.Get("locale") != "tr" {
		t.Fatalf("url = %s", raw)
	}
	for _, page := range []string{"sign-up", "reset-password"} {
		raw, err := c.HostedSignInURL(foxlogin.HostedSignInURLInput{RedirectURI: "https://app.example/cb", State: "s1", CodeChallenge: pkce.CodeChallenge, Page: page})
		if err != nil || !strings.HasPrefix(raw, srv.URL+"/hosted/"+page+"?") || strings.Contains(raw, "locale=") {
			t.Fatalf("%s url = %s, %v", page, raw, err)
		}
	}
	_, err = c.HostedSignInURL(foxlogin.HostedSignInURLInput{RedirectURI: "https://app.example/cb", State: "s1", Page: "../admin"})
	assertCodeStatus(t, err, "invalid_field", 0)
	_, err = c.HostedSignInURL(foxlogin.HostedSignInURLInput{RedirectURI: "https://app.example/cb", CodeChallenge: pkce.CodeChallenge})
	assertCodeStatus(t, err, "invalid_state", 0)

	kept := foxlogin.HostedRedirectInput{State: "s1", CodeVerifier: pkce.CodeVerifier, RedirectURI: "https://app.example/cb"}

	// Nothing to handle.
	if res, err := c.HandleHostedRedirect(ctx, url.Values{}, kept); res != nil || err != nil {
		t.Fatalf("empty query = %+v, %v", res, err)
	}
	// Another state, or none kept: refused, and nothing is sent.
	_, err = c.HandleHostedRedirect(ctx, url.Values{"code": {"hc_1"}, "state": {"other"}, "fox_region": {"eu"}}, kept)
	assertCodeStatus(t, err, "invalid_state", 400)
	_, err = c.HandleHostedRedirect(ctx, url.Values{"code": {"hc_1"}, "fox_region": {"eu"}}, foxlogin.HostedRedirectInput{CodeVerifier: pkce.CodeVerifier})
	assertCodeStatus(t, err, "invalid_state", 400)
	rec.mu.Lock()
	for _, call := range rec.calls {
		if call.Path == "/v1/client/hosted/token" {
			t.Fatal("the code was sent although the state did not match")
		}
	}
	rec.mu.Unlock()
	if url, _ := c.HostedSignOutURL(ctx, foxlogin.HostedSignOutURLInput{RedirectURI: "https://app.example/"}); url != "" {
		t.Fatalf("sign-out url while signed out = %q", url)
	}

	// A refused exchange.
	_, err = c.ExchangeHostedCode(ctx, foxlogin.ExchangeHostedCodeInput{Code: "hc_1", CodeVerifier: "bad", RedirectURI: "https://app.example/cb", Region: "eu"})
	var fe *foxlogin.Error
	if !asFox(err, &fe) || fe.Code != "invalid_grant" || fe.Status != 400 || fe.Details["reason"] != "pkce_mismatch" {
		t.Fatalf("err = %v", err)
	}
	if c.State().SignedIn {
		t.Fatal("signed in after a refused exchange")
	}

	res, err := c.HandleHostedRedirect(ctx, url.Values{"code": {"hc_1"}, "state": {"s1"}, "fox_region": {"eu"}}, kept)
	if err != nil || res == nil || res.User == nil || res.User.ID != "usr_eu_1" {
		t.Fatalf("HandleHostedRedirect = %+v, %v", res, err)
	}
	got := rec.last(t, "/v1/client/hosted/token")
	if got.Body["code"] != "hc_1" || got.Body["code_verifier"] != pkce.CodeVerifier || got.Body["redirect_uri"] != "https://app.example/cb" || len(got.Body) != 3 || got.Key != "pk_live_eu_x" {
		t.Fatalf("token = %+v", got)
	}
	wantToken(t, c, "at8")

	raw, err = c.HostedSignOutURL(ctx, foxlogin.HostedSignOutURLInput{RedirectURI: "https://app.example/", State: "bye"})
	if err != nil {
		t.Fatal(err)
	}
	u, _ = url.Parse(raw)
	q = u.Query()
	if !strings.HasPrefix(raw, srv.URL+"/hosted/sign-out?") || q.Get("session_id") != "ses_1" || q.Get("redirect_uri") != "https://app.example/" || q.Get("state") != "bye" || q.Get("publishable_key") != "pk_live_eu_x" {
		t.Fatalf("sign-out url = %s", raw)
	}
}

func TestHostedCodeIsExchangedAtTheRegionOfTheReturn(t *testing.T) {
	trUser := testUser()
	trUser.ID, trUser.Region = "usr_tr_1", "TR"
	rt := &regionTransport{handler: func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/client/app":
			writeJSON(w, 200, map[string]any{})
		case "/v1/client/hosted/token", "/v1/client/sign_in/magic_link/verify":
			if strings.HasPrefix(r.Host, "tr.") {
				writeJSON(w, 200, session(1, trUser))
			} else {
				fail(w, 400, "invalid_grant", map[string]any{"reason": "unknown_code"})
			}
		default:
			fail(w, 404, "not_found", nil)
		}
	}}
	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: &http.Client{Transport: rt}})
	ctx := context.Background()
	res, err := c.HandleHostedRedirect(ctx, url.Values{"code": {"hc_1"}, "state": {"s1"}, "fox_region": {"tr"}},
		foxlogin.HostedRedirectInput{State: "s1", CodeVerifier: "v", RedirectURI: "https://app.example/cb"})
	if err != nil || res.User.ID != "usr_tr_1" {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if !rt.called("tr.auth.foxlogin.app/v1/client/hosted/token") || rt.called("eu.auth.foxlogin.app/v1/client/hosted/token") {
		t.Fatalf("calls = %v", rt.calls)
	}
	raw, err := c.HostedSignOutURL(ctx, foxlogin.HostedSignOutURLInput{RedirectURI: "https://app.example/"})
	if err != nil || !strings.HasPrefix(raw, "https://tr.auth.foxlogin.app/hosted/sign-out?") {
		t.Fatalf("sign-out url = %q, %v", raw, err)
	}

	c2, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: &http.Client{Transport: rt}})
	out, err := c2.HandleRedirect(ctx, url.Values{"fox_magic": {"fml_1"}, "fox_region": {"tr"}}, "")
	if err != nil || out == nil || out.SignIn == nil || out.SignIn.User.ID != "usr_tr_1" {
		t.Fatalf("magic = %+v, %v", out, err)
	}
	if !rt.called("tr.auth.foxlogin.app/v1/client/sign_in/magic_link/verify") {
		t.Fatalf("calls = %v", rt.calls)
	}
}

func TestAdminBatchPasskeysInvitationsAndProviders(t *testing.T) {
	rec := &recorder{}
	inv := map[string]any{"id": "inv_1", "region": "EU", "email": "new@b.com", "country": "DE", "status": "pending",
		"labels": map[string]string{"team": "a"}, "created_at": "2026-12-01T00:00:00Z", "expires_at": "2026-12-08T00:00:00Z", "send_count": 1}
	provider := map[string]any{"provider": "github", "enabled": true, "mode": "custom", "client_id": "Iv1.abc", "secret_set": true, "status": "ready",
		"redirect_url": "https://eu.auth.foxlogin.app/v1/oauth/github/callback", "shown_name": nil}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := rec.add(r)
		base := "/v1/applications/app_1"
		switch r.Method + " " + strings.TrimPrefix(r.URL.Path, base) {
		case "POST /users/batch":
			writeJSON(w, 200, map[string]any{"data": []any{testUser()}, "not_found": []string{"usr_eu_9"}, "regions_unavailable": []string{"TR"}, "partial": true})
		case "GET /users/usr_eu_1/passkeys":
			writeJSON(w, 200, map[string]any{"data": []any{map[string]any{"id": "pk_1", "name": "MacBook", "backed_up": false, "created_at": "2026-12-01T00:00:00Z", "last_used_at": "2026-12-02T00:00:00Z"}}})
		case "DELETE /users/usr_eu_1/passkeys/pk_1":
			w.WriteHeader(204)
		case "POST /invitations":
			if _, ok := c.Body["name"]; ok && c.Body["name"] == nil {
				fail(w, 400, "invalid_field", nil)
				return
			}
			writeJSON(w, 201, inv)
		case "POST /invitations/bulk":
			writeJSON(w, 200, map[string]any{"created": 1, "failed": 1, "data": []any{
				map[string]any{"email": "new@b.com", "status": "created", "invitation": inv},
				map[string]any{"email": "bad", "status": "failed", "error": map[string]any{"code": "invalid_email", "message": "x"}},
			}})
		case "GET /invitations":
			writeJSON(w, 200, map[string]any{"data": []any{inv}, "next_cursor": "c2", "partial": false, "regions_unavailable": []string{}, "counts": map[string]int{"pending": 1, "accepted": 2}})
		case "GET /invitations/inv_1", "POST /invitations/inv_1/resend":
			writeJSON(w, 200, inv)
		case "POST /invitations/inv_1/revoke":
			revoked := map[string]any{}
			for k, v := range inv {
				revoked[k] = v
			}
			revoked["status"] = "revoked"
			writeJSON(w, 200, revoked)
		case "GET /providers":
			writeJSON(w, 200, map[string]any{"data": []any{provider}})
		case "GET /providers/github", "PUT /providers/github":
			writeJSON(w, 200, provider)
		default:
			fail(w, 404, "not_found", nil)
		}
	}))
	defer srv.Close()

	admin, err := foxlogin.NewAdminClient(foxlogin.AdminOptions{APIKey: "fk_live_test", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	at := func(suffix string) recorded { return rec.last(t, "/v1/applications/app_1"+suffix) }

	batch, err := admin.Users.Batch(ctx, "app_1", []string{"usr_eu_1", "usr_eu_9"})
	if err != nil || len(batch.Data) != 1 || batch.Data[0].ID != "usr_eu_1" || batch.NotFound[0] != "usr_eu_9" || !batch.Partial || batch.RegionsUnavailable[0] != "TR" {
		t.Fatalf("Batch = %+v, %v", batch, err)
	}
	if got := at("/users/batch"); got.Auth != "Bearer fk_live_test" || len(got.Body["ids"].([]any)) != 2 {
		t.Fatalf("batch = %+v", got)
	}

	passkeys, err := admin.Users.ListPasskeys(ctx, "app_1", "usr_eu_1")
	if err != nil || len(passkeys) != 1 || passkeys[0].LastUsedAt == nil {
		t.Fatalf("ListPasskeys = %+v, %v", passkeys, err)
	}
	if err := admin.Users.DeletePasskey(ctx, "app_1", "usr_eu_1", "pk_1"); err != nil {
		t.Fatal(err)
	}
	if got := at("/users/usr_eu_1/passkeys/pk_1"); got.Method != http.MethodDelete {
		t.Fatalf("delete = %+v", got)
	}

	// Only the given fields are sent: the server refuses unknown and null fields.
	one, err := admin.Invitations.Create(ctx, "app_1", foxlogin.CreateInvitationInput{Email: "new@b.com", Country: "DE"})
	if err != nil || one.ID != "inv_1" || one.Status != "pending" || one.Labels["team"].String() != "a" {
		t.Fatalf("Create = %+v, %v", one, err)
	}
	if got := at("/invitations"); len(got.Body) != 2 || got.Body["email"] != "new@b.com" || got.Body["country"] != "DE" {
		t.Fatalf("create body = %+v", got.Body)
	}
	if _, err := admin.Invitations.Create(ctx, "app_1", foxlogin.CreateInvitationInput{Email: "new@b.com", Country: "DE", Name: "Ece",
		Labels: foxlogin.Labels{"team": foxlogin.Label("a")}, RedirectURL: "https://app.example/join", ExpiresInDays: 7, InviterName: "Ali", Profile: map[string]any{"username": "ece"}}); err != nil {
		t.Fatal(err)
	}
	if got := at("/invitations"); len(got.Body) != 8 || got.Body["expires_in_days"] != float64(7) || got.Body["redirect_url"] != "https://app.example/join" || got.Body["inviter_name"] != "Ali" {
		t.Fatalf("create body = %+v", got.Body)
	}

	bulk, err := admin.Invitations.Bulk(ctx, "app_1", foxlogin.BulkInvitationsInput{Emails: []string{"new@b.com", "bad"}, Country: "DE"})
	if err != nil || bulk.Created != 1 || bulk.Failed != 1 || bulk.Data[0].Invitation.ID != "inv_1" || bulk.Data[1].Error.Code != "invalid_email" {
		t.Fatalf("Bulk = %+v, %v", bulk, err)
	}
	if got := at("/invitations/bulk"); len(got.Body) != 2 || len(got.Body["emails"].([]any)) != 2 {
		t.Fatalf("bulk body = %+v", got.Body)
	}

	list, err := admin.Invitations.List(ctx, "app_1", foxlogin.ListInvitationsInput{Status: "pending", Email: "new@b.com", Limit: 10, Cursor: "c1"})
	if err != nil || len(list.Data) != 1 || list.NextCursor == nil || *list.NextCursor != "c2" || list.Counts["accepted"] != 2 {
		t.Fatalf("List = %+v, %v", list, err)
	}
	q, _ := url.ParseQuery(at("/invitations").Query)
	if q.Get("status") != "pending" || q.Get("email") != "new@b.com" || q.Get("limit") != "10" || q.Get("cursor") != "c1" {
		t.Fatalf("list query = %v", q)
	}
	if _, err := admin.Invitations.List(ctx, "app_1", foxlogin.ListInvitationsInput{}); err != nil {
		t.Fatal(err)
	}
	if got := at("/invitations"); got.Query != "" {
		t.Fatalf("list query = %q", got.Query)
	}
	if one, err = admin.Invitations.Get(ctx, "app_1", "inv_1"); err != nil || one.ID != "inv_1" {
		t.Fatalf("Get = %+v, %v", one, err)
	}
	if one, err = admin.Invitations.Revoke(ctx, "app_1", "inv_1"); err != nil || one.Status != "revoked" {
		t.Fatalf("Revoke = %+v, %v", one, err)
	}
	if one, err = admin.Invitations.Resend(ctx, "app_1", "inv_1"); err != nil || one.SendCount != 1 {
		t.Fatalf("Resend = %+v, %v", one, err)
	}

	providers, err := admin.Providers.List(ctx, "app_1")
	if err != nil || len(providers) != 1 || providers[0].Provider != "github" || !providers[0].SecretSet {
		t.Fatalf("List = %+v, %v", providers, err)
	}
	if p, err := admin.Providers.Get(ctx, "app_1", "github"); err != nil || p.Status != "ready" || p.ClientID == nil || *p.ClientID != "Iv1.abc" {
		t.Fatalf("Get = %+v, %v", p, err)
	}
	on := true
	if _, err := admin.Providers.Update(ctx, "app_1", "github", foxlogin.UpdateProviderInput{Enabled: &on, Mode: "custom",
		Credentials: &foxlogin.ProviderCredentials{ClientID: "Iv1.abc", ClientSecret: "from-env"}}); err != nil {
		t.Fatal(err)
	}
	got := at("/providers/github")
	creds, _ := got.Body["credentials"].(map[string]any)
	if got.Method != http.MethodPut || got.Body["enabled"] != true || got.Body["mode"] != "custom" || len(creds) != 2 || creds["client_id"] != "Iv1.abc" {
		t.Fatalf("update = %+v", got)
	}
	off := false
	if _, err := admin.Providers.Update(ctx, "app_1", "github", foxlogin.UpdateProviderInput{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	if got := at("/providers/github"); len(got.Body) != 1 || got.Body["enabled"] != false {
		t.Fatalf("update(off) = %+v", got.Body)
	}
}
