package foxlogin_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	foxlogin "github.com/METANETSOFT/foxlogin-go"
	"github.com/golang-jwt/jwt/v5"
)

func TestVerifyTokenAcceptsEdDSAAndRejectsOthers(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "eu-v1"
	keys := foxlogin.NewStaticKeySource(map[string]ed25519.PublicKey{kid: pub})

	now := time.Now()
	sign := func(iss string) string {
		claims := foxlogin.SessionClaims{
			Region:        "EU",
			ApplicationID: "app_1",
			SessionID:     "ses_1",
			Labels:        foxlogin.Labels{},
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer:    iss,
				Subject:   "usr_eu_1",
				IssuedAt:  jwt.NewNumericDate(now),
				ExpiresAt: jwt.NewNumericDate(now.Add(10 * time.Minute)),
			},
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
		tok.Header["kid"] = kid
		s, err := tok.SignedString(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	ctx := context.Background()
	token := sign("https://api.foxlogin.app")

	claims, err := foxlogin.VerifyToken(ctx, token, foxlogin.VerifyOptions{Keys: keys, MultiApp: true})
	if err != nil {
		t.Fatalf("verify good token: %v", err)
	}
	if claims.Subject != "usr_eu_1" {
		t.Fatalf("sub = %q", claims.Subject)
	}

	_, err = foxlogin.VerifyToken(ctx, token, foxlogin.VerifyOptions{Keys: keys, ApplicationID: "app_other"})
	assertFoxError(t, err, "wrong_application")

	wrongIssuer := sign("https://evil.example")
	_, err = foxlogin.VerifyToken(ctx, wrongIssuer, foxlogin.VerifyOptions{Keys: keys})
	assertFoxError(t, err, "invalid_token")

	// alg: none, forged by hand — a correctly configured parser must never reach signature
	// verification for this header.
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"eu-v1"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"x","iss":"https://api.foxlogin.app","exp":9999999999}`))
	noneToken := header + "." + payload + "."
	_, err = foxlogin.VerifyToken(ctx, noneToken, foxlogin.VerifyOptions{Keys: keys})
	assertFoxError(t, err, "invalid_token")

	// HS256, signed with a shared secret: must be rejected outright since the SDK pins to
	// EdDSA.
	hsClaims := jwt.MapClaims{
		"sub": "usr_eu_1", "iss": "https://api.foxlogin.app",
		"exp": now.Add(10 * time.Minute).Unix(), "iat": now.Unix(),
	}
	hsToken := jwt.NewWithClaims(jwt.SigningMethodHS256, hsClaims)
	hsToken.Header["kid"] = kid
	hsSigned, err := hsToken.SignedString([]byte("shared-secret"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = foxlogin.VerifyToken(ctx, hsSigned, foxlogin.VerifyOptions{Keys: keys})
	assertFoxError(t, err, "invalid_token")
}

func TestVerifyTokenRejectsUnknownKid(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := foxlogin.NewStaticKeySource(map[string]ed25519.PublicKey{"known": pub})

	now := time.Now()
	claims := foxlogin.SessionClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: "https://api.foxlogin.app", Subject: "usr_1",
			IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = "unknown-kid"
	signed, err := tok.SignedString(priv)
	if err != nil {
		t.Fatal(err)
	}

	_, err = foxlogin.VerifyToken(context.Background(), signed, foxlogin.VerifyOptions{Keys: keys})
	assertFoxError(t, err, "invalid_token")
}

// TestVerifyTokenRequiresApplicationIDByDefault is the fox-operations#3960 regression test:
// every application in a region signs with the same region key, so a good signature alone
// never says which application issued the token. An attacker who signs up for their own
// free application, sets labels like {"role":"admin"} or a victim's email, and sends their
// own validly-signed token to a customer backend that forgot to check the application must
// be rejected by default — not silently accepted because the signature checks out.
func TestVerifyTokenRequiresApplicationIDByDefault(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "eu-v1"
	keys := foxlogin.NewStaticKeySource(map[string]ed25519.PublicKey{kid: pub})
	now := time.Now()

	sign := func(aud, legacyApp string, labels foxlogin.Labels) string {
		claims := foxlogin.SessionClaims{
			Region:        "EU",
			ApplicationID: legacyApp,
			Audience:      aud,
			SessionID:     "ses_attacker",
			Labels:        labels,
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer:    "https://api.foxlogin.app",
				Subject:   "usr_attacker",
				IssuedAt:  jwt.NewNumericDate(now),
				ExpiresAt: jwt.NewNumericDate(now.Add(10 * time.Minute)),
			},
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
		tok.Header["kid"] = kid
		s, err := tok.SignedString(priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	ctx := context.Background()

	// Attacker signs their own app's token for their own free app ("app_attacker"), with
	// spoofed admin labels. It is validly signed by the shared region key.
	attackerToken := sign("app_attacker", "app_attacker", foxlogin.Labels{"role": foxlogin.Label("admin")})

	// 1. A customer backend that forgot to pass ApplicationID (the pre-fix default
	// behavior that caused #3960) must now be rejected outright, not silently accepted.
	_, err = foxlogin.VerifyToken(ctx, attackerToken, foxlogin.VerifyOptions{Keys: keys})
	assertFoxError(t, err, "missing_application_id")

	// 2. A victim backend that does pass its own ApplicationID ("app_victim") must reject
	// the attacker's token for a different application: this is the actual cross-tenant
	// takeover the issue describes.
	_, err = foxlogin.VerifyToken(ctx, attackerToken, foxlogin.VerifyOptions{Keys: keys, ApplicationID: "app_victim"})
	assertFoxError(t, err, "wrong_application")

	// 3. The same attacker, verifying against their own application id, succeeds: the
	// check is about cross-tenant separation, not about rejecting every token.
	claims, err := foxlogin.VerifyToken(ctx, attackerToken, foxlogin.VerifyOptions{Keys: keys, ApplicationID: "app_attacker"})
	if err != nil {
		t.Fatalf("verify own application: %v", err)
	}
	if claims.Subject != "usr_attacker" {
		t.Fatalf("sub = %q", claims.Subject)
	}

	// 4. A backend that deliberately serves more than one of its own applications may opt
	// out explicitly with MultiApp and check the audience itself.
	if _, err := foxlogin.VerifyToken(ctx, attackerToken, foxlogin.VerifyOptions{Keys: keys, MultiApp: true}); err != nil {
		t.Fatalf("verify with MultiApp: %v", err)
	}

	// 5. Backward compatibility: a token signed before the aud claim existed (legacy "app"
	// only, no "aud") still falls back to ApplicationID/app for the comparison, so existing
	// tokens issued before this fix keep working with an explicit ApplicationID check.
	legacyToken := sign("", "app_legacy", foxlogin.Labels{})
	if _, err := foxlogin.VerifyToken(ctx, legacyToken, foxlogin.VerifyOptions{Keys: keys, ApplicationID: "app_legacy"}); err != nil {
		t.Fatalf("verify legacy aud-missing token against matching app: %v", err)
	}
	_, err = foxlogin.VerifyToken(ctx, legacyToken, foxlogin.VerifyOptions{Keys: keys, ApplicationID: "app_victim"})
	assertFoxError(t, err, "wrong_application")
}

func assertFoxError(t *testing.T, err error, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected an error with code %q, got nil", code)
	}
	var fe *foxlogin.Error
	if !errors.As(err, &fe) {
		t.Fatalf("expected *foxlogin.Error, got %T: %v", err, err)
	}
	if fe.Code != code {
		t.Fatalf("code = %q, want %q", fe.Code, code)
	}
	if fe.Status != 401 {
		t.Fatalf("status = %d, want 401", fe.Status)
	}
}
