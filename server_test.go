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
			Labels:        map[string]string{},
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

	claims, err := foxlogin.VerifyToken(ctx, token, foxlogin.VerifyOptions{Keys: keys})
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
