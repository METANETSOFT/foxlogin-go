package foxlogin

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Issuer is the issuer every Fox Login access token carries.
const Issuer = "https://api.foxlogin.app"

// DefaultJWKSURL is the default JSON Web Key Set endpoint used to verify tokens.
const DefaultJWKSURL = Issuer + "/.well-known/jwks.json"

// SessionClaims are the claims carried by a Fox Login access token.
type SessionClaims struct {
	Region        string            `json:"rgn"`
	ApplicationID string            `json:"app"`
	SessionID     string            `json:"sid"`
	Labels        map[string]string `json:"labels"`
	jwt.RegisteredClaims
}

// KeySource resolves a JWKS key id to an Ed25519 public key. The default, used when
// VerifyOptions.Keys is nil, fetches and caches https://api.foxlogin.app/.well-known/jwks.json.
// Tests should inject their own KeySource (see NewStaticKeySource) instead of talking to the
// network.
type KeySource interface {
	PublicKey(ctx context.Context, kid string) (ed25519.PublicKey, error)
}

// NewStaticKeySource returns a KeySource backed by a fixed set of keys, keyed by kid. Use it in
// tests to inject locally generated Ed25519 keys instead of fetching a JWKS over the network.
func NewStaticKeySource(keys map[string]ed25519.PublicKey) KeySource {
	return staticKeySource(keys)
}

type staticKeySource map[string]ed25519.PublicKey

func (s staticKeySource) PublicKey(_ context.Context, kid string) (ed25519.PublicKey, error) {
	key, ok := s[kid]
	if !ok {
		return nil, &Error{Status: 401, Code: "invalid_token", Message: fmt.Sprintf("unknown key id %q", kid)}
	}
	return key, nil
}

// jwk is one entry of a JSON Web Key Set, restricted to the Ed25519 (OKP) shape Fox Login
// issues.
type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
}

type jwksDocument struct {
	Keys []jwk `json:"keys"`
}

// JWKSKeySource fetches and caches a JSON Web Key Set over HTTP. The cache is valid for TTL
// (default 1 hour); a kid that is not found in a fresh cache triggers exactly one refetch, so a
// freshly rotated key is picked up without waiting out the full TTL.
type JWKSKeySource struct {
	URL        string
	HTTPClient *http.Client
	TTL        time.Duration

	mu      sync.Mutex
	keys    map[string]ed25519.PublicKey
	fetched time.Time
}

// NewJWKSKeySource returns a JWKSKeySource for url with the default 1 hour TTL and
// http.DefaultClient.
func NewJWKSKeySource(url string) *JWKSKeySource {
	return &JWKSKeySource{URL: url, TTL: time.Hour}
}

func (j *JWKSKeySource) client() *http.Client {
	if j.HTTPClient != nil {
		return j.HTTPClient
	}
	return http.DefaultClient
}

func (j *JWKSKeySource) ttl() time.Duration {
	if j.TTL > 0 {
		return j.TTL
	}
	return time.Hour
}

// PublicKey implements KeySource.
func (j *JWKSKeySource) PublicKey(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	j.mu.Lock()
	defer j.mu.Unlock()

	if j.keys != nil && time.Since(j.fetched) < j.ttl() {
		if key, ok := j.keys[kid]; ok {
			return key, nil
		}
	}

	if err := j.fetchLocked(ctx); err != nil {
		return nil, err
	}

	key, ok := j.keys[kid]
	if !ok {
		return nil, &Error{Status: 401, Code: "invalid_token", Message: fmt.Sprintf("unknown key id %q", kid)}
	}
	return key, nil
}

func (j *JWKSKeySource) fetchLocked(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, j.URL, nil)
	if err != nil {
		return &Error{Status: 0, Code: "jwks_fetch_failed", Message: fmt.Sprintf("could not build JWKS request: %v", err)}
	}
	req.Header.Set("Accept", "application/json")

	res, err := j.client().Do(req)
	if err != nil {
		return &Error{Status: 0, Code: "jwks_fetch_failed", Message: fmt.Sprintf("could not fetch JWKS: %v", err), Retryable: true}
	}
	defer res.Body.Close()

	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return &Error{Status: res.StatusCode, Code: "jwks_fetch_failed", Message: fmt.Sprintf("JWKS endpoint returned HTTP %d", res.StatusCode)}
	}

	var doc jwksDocument
	if err := json.NewDecoder(res.Body).Decode(&doc); err != nil {
		return &Error{Status: 0, Code: "jwks_fetch_failed", Message: fmt.Sprintf("could not decode JWKS: %v", err)}
	}

	keys := make(map[string]ed25519.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || k.Kid == "" {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		keys[k.Kid] = ed25519.PublicKey(raw)
	}

	j.keys = keys
	j.fetched = time.Now()
	return nil
}

var defaultKeySources sync.Map // url (string) -> *JWKSKeySource

func defaultKeySourceFor(url string) *JWKSKeySource {
	if existing, ok := defaultKeySources.Load(url); ok {
		return existing.(*JWKSKeySource)
	}
	ks := NewJWKSKeySource(url)
	actual, _ := defaultKeySources.LoadOrStore(url, ks)
	return actual.(*JWKSKeySource)
}

// VerifyOptions configures VerifyToken.
type VerifyOptions struct {
	// JWKSURL overrides DefaultJWKSURL. Ignored when Keys is set.
	JWKSURL string
	// ApplicationID, when set, rejects tokens whose "app" claim does not match (error code
	// "wrong_application").
	ApplicationID string
	// Keys overrides the default (cached, network-fetching) key source. Inject a
	// NewStaticKeySource in tests.
	Keys KeySource
}

// VerifyToken verifies a Fox Login access token: signature (EdDSA/Ed25519 only — alg "none",
// HS256, RS256 and anything else are rejected), issuer, expiry (60 second leeway) and,
// optionally, the application id. It returns the token's claims, or an *Error (status 401,
// code "invalid_token" or "wrong_application") on failure.
func VerifyToken(ctx context.Context, token string, opts VerifyOptions) (*SessionClaims, error) {
	keys := opts.Keys
	if keys == nil {
		url := opts.JWKSURL
		if url == "" {
			url = DefaultJWKSURL
		}
		keys = defaultKeySourceFor(url)
	}

	keyFunc := func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, fmt.Errorf("token has no kid header")
		}
		return keys.PublicKey(ctx, kid)
	}

	claims := &SessionClaims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"EdDSA"}),
		jwt.WithIssuer(Issuer),
		jwt.WithLeeway(60*time.Second),
	)
	if _, err := parser.ParseWithClaims(token, claims, keyFunc); err != nil {
		return nil, &Error{Status: 401, Code: "invalid_token", Message: err.Error()}
	}

	if opts.ApplicationID != "" && claims.ApplicationID != opts.ApplicationID {
		return nil, &Error{Status: 401, Code: "wrong_application", Message: "the token belongs to another application"}
	}

	return claims, nil
}
