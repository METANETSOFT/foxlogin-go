package server

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/METANETSOFT/foxlogin-go/internal/core"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/golang-jwt/jwt/v5"
)

// SessionClaims are the claims carried by a Fox Login access token.
type SessionClaims struct {
	Region        string `json:"rgn"`
	ApplicationID string `json:"app"`
	// Audience is the application this token was issued for (= ApplicationID). Absent in
	// tokens signed before fox-operations#3960; VerifyToken falls back to ApplicationID
	// ("app") in that case.
	Audience  string `json:"aud,omitempty"`
	SessionID string `json:"sid"`
	Labels    Labels `json:"labels"`
	// AMR says how the user authenticated in this session: "pwd", "otp", "sms", "google",
	// "passkey", "totp", "recovery", "mfa", ... Empty on tokens from older servers.
	AMR []string `json:"amr,omitempty"`
	// AuthTime is when the user last authenticated (sign-in or StepUp), in Unix seconds. 0
	// when the token does not carry it.
	AuthTime int64 `json:"auth_time,omitempty"`
	// MFA reports that a second factor was passed in this session; MFATime says when.
	MFA     bool  `json:"mfa,omitempty"`
	MFATime int64 `json:"mfa_time,omitempty"`
	// Email and EmailVerified are present only when the application turned email claims on
	// and the user has an email address.
	Email         string `json:"email,omitempty"`
	EmailVerified *bool  `json:"email_verified,omitempty"`
	// PhoneNumber (E.164), PhoneNumberVerified and PreferredUsername are present only when the
	// application turned identifier claims on and the user has that identifier.
	PhoneNumber         string `json:"phone_number,omitempty"`
	PhoneNumberVerified *bool  `json:"phone_number_verified,omitempty"`
	PreferredUsername   string `json:"preferred_username,omitempty"`
	// Req lists the open requirements of a restricted (requirements) token. VerifyToken never
	// returns claims with Req set: such a token is refused with requirements_pending.
	Req []string `json:"req,omitempty"`
	jwt.RegisteredClaims
}

// Token signature algorithms Fox Login issues. An application's tokens use one of them (its
// token_alg setting).
const (
	AlgEdDSA   = "EdDSA"
	AlgMLDSA44 = "ML-DSA-44" // FIPS 204, JOSE per RFC 9964 (JWK kty "AKP")
)

// VerificationKey is one published signing key: its algorithm and the public key bytes for
// that algorithm. A token is verified only with the algorithm of the key its kid names.
type VerificationKey struct {
	// Alg is AlgEdDSA or AlgMLDSA44.
	Alg string
	// Ed25519 is set when Alg is AlgEdDSA.
	Ed25519 ed25519.PublicKey
	// MLDSA44 is the 1312-byte ML-DSA-44 public key, set when Alg is AlgMLDSA44.
	MLDSA44 []byte
}

// VerificationKeySource resolves a key id to a key of either algorithm. JWKSKeySource and the
// result of NewStaticJWKS implement it. A KeySource that does not implement it serves Ed25519
// keys only, so ML-DSA-44 tokens are refused with it.
type VerificationKeySource interface {
	VerificationKey(ctx context.Context, kid string) (*VerificationKey, error)
}

// KeySource resolves a JWKS key id to an Ed25519 public key. The default, used when
// VerifyOptions.Keys is nil, fetches and caches https://api.foxlogin.app/.well-known/jwks.json.
// Tests should inject their own KeySource (see NewStaticKeySource, NewStaticJWKS) instead of
// talking to the network. A KeySource that also implements VerificationKeySource can serve
// ML-DSA-44 keys.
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
		return nil, unknownKid(kid)
	}
	return key, nil
}

func unknownKid(kid string) *Error {
	return &Error{Status: 401, Code: "invalid_token", Message: fmt.Sprintf("unknown key id %q", kid)}
}

// jwk is one entry of a JSON Web Key Set, in the two shapes Fox Login publishes: Ed25519
// (kty "OKP", crv "Ed25519", x) and ML-DSA-44 (kty "AKP", alg "ML-DSA-44", pub).
type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Pub string `json:"pub"`
}

type jwksDocument struct {
	Keys []jwk `json:"keys"`
}

// verificationKey returns the key a JWK publishes, or nil when the entry is not a signing key
// of a supported type and algorithm (such entries are skipped).
func (k jwk) verificationKey() *VerificationKey {
	if k.Kid == "" || (k.Use != "" && k.Use != "sig") {
		return nil
	}
	switch {
	case k.Kty == "OKP" && k.Crv == "Ed25519" && (k.Alg == "" || k.Alg == AlgEdDSA || k.Alg == "Ed25519"):
		raw, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil
		}
		return &VerificationKey{Alg: AlgEdDSA, Ed25519: ed25519.PublicKey(raw)}
	case k.Kty == "AKP" && k.Alg == AlgMLDSA44:
		raw, err := base64.RawURLEncoding.DecodeString(k.Pub)
		if err != nil || len(raw) != mldsa44.PublicKeySize {
			return nil
		}
		return &VerificationKey{Alg: AlgMLDSA44, MLDSA44: raw}
	}
	return nil
}

func keysOf(doc jwksDocument) map[string]*VerificationKey {
	keys := make(map[string]*VerificationKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if vk := k.verificationKey(); vk != nil {
			keys[k.Kid] = vk
		}
	}
	return keys
}

type staticJWKS map[string]*VerificationKey

func (s staticJWKS) VerificationKey(_ context.Context, kid string) (*VerificationKey, error) {
	key, ok := s[kid]
	if !ok {
		return nil, unknownKid(kid)
	}
	return key, nil
}

func (s staticJWKS) PublicKey(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	return ed25519Of(s.VerificationKey(ctx, kid))
}

func ed25519Of(key *VerificationKey, err error) (ed25519.PublicKey, error) {
	if err != nil {
		return nil, err
	}
	if key.Alg != AlgEdDSA {
		return nil, &Error{Status: 401, Code: "invalid_token", Message: "the key is not an Ed25519 key"}
	}
	return key.Ed25519, nil
}

// NewStaticJWKS returns a KeySource (that is also a VerificationKeySource) backed by a fixed
// JSON Web Key Set document ({"keys": [...]}), with Ed25519 and ML-DSA-44 keys. Use it in
// tests, or to verify tokens without fetching the key set.
func NewStaticJWKS(jwksJSON []byte) (KeySource, error) {
	var doc jwksDocument
	if err := json.Unmarshal(jwksJSON, &doc); err != nil {
		return nil, &Error{Status: 0, Code: "invalid_jwks", Message: fmt.Sprintf("could not decode JWKS: %v", err)}
	}
	return staticJWKS(keysOf(doc)), nil
}

// JWKSKeySource fetches and caches a JSON Web Key Set over HTTP. The cache is valid for TTL
// (default 1 hour); a kid that is not found in a fresh cache triggers one refetch, so a freshly
// rotated key is picked up without waiting out the full TTL. Unknown kids refetch at most once
// every 30 seconds.
type JWKSKeySource struct {
	URL        string
	HTTPClient *http.Client
	TTL        time.Duration

	mu      sync.Mutex
	keys    map[string]*VerificationKey
	fetched time.Time
}

// jwksRefetchCooldown is the shortest time between two fetches caused by unknown key ids.
const jwksRefetchCooldown = 30 * time.Second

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

// PublicKey implements KeySource: the Ed25519 key with this id. A key of another algorithm is
// an "invalid_token" error; use VerificationKey for those.
func (j *JWKSKeySource) PublicKey(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	return ed25519Of(j.VerificationKey(ctx, kid))
}

// VerificationKey implements VerificationKeySource.
func (j *JWKSKeySource) VerificationKey(ctx context.Context, kid string) (*VerificationKey, error) {
	j.mu.Lock()
	defer j.mu.Unlock()

	if j.keys != nil {
		age := time.Since(j.fetched)
		if age < j.ttl() {
			if key, ok := j.keys[kid]; ok {
				return key, nil
			}
			if age < jwksRefetchCooldown {
				// Just fetched: an unknown kid is not a reason to ask again yet.
				return nil, unknownKid(kid)
			}
		}
	}
	if err := j.fetchLocked(ctx); err != nil {
		return nil, err
	}
	key, ok := j.keys[kid]
	if !ok {
		return nil, unknownKid(kid)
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
	j.keys = keysOf(doc)
	j.fetched = time.Now()
	return nil
}

var defaultKeySources sync.Map // url (string) -> *JWKSKeySource

func defaultKeySourceFor(url string, client *http.Client) *JWKSKeySource {
	key := fmt.Sprintf("%p|%s", client, url)
	if existing, ok := defaultKeySources.Load(key); ok {
		return existing.(*JWKSKeySource)
	}
	ks := NewJWKSKeySource(url)
	ks.HTTPClient = client
	actual, _ := defaultKeySources.LoadOrStore(key, ks)
	return actual.(*JWKSKeySource)
}

// discoveryKeys serves keys from every key set the discovery document lists (jwks_uris), and
// sets the issuer to the document's. An unknown kid reads the document again first, so a
// region added later verifies without an update. A key set that cannot be read is skipped.
type discoveryKeys struct {
	d      *core.Discovery
	client *http.Client
	issuer *string
	fixed  bool
}

func (k *discoveryKeys) PublicKey(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	return ed25519Of(k.VerificationKey(ctx, kid))
}

func (k *discoveryKeys) find(ctx context.Context, doc DiscoveryDocument, kid string) (*VerificationKey, error) {
	if !k.fixed {
		*k.issuer = doc.Issuer
	}
	urls := doc.JWKSURIs
	if len(urls) == 0 {
		urls = []string{DefaultJWKSURL}
	}
	var firstErr error
	for _, u := range urls {
		key, err := defaultKeySourceFor(u, k.client).VerificationKey(ctx, kid)
		if err == nil {
			return key, nil
		}
		if fe, ok := err.(*Error); ok && fe.Code == "jwks_fetch_failed" && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return nil, unknownKid(kid)
}

func (k *discoveryKeys) VerificationKey(ctx context.Context, kid string) (*VerificationKey, error) {
	key, err := k.find(ctx, k.d.Get(ctx, k.client), kid)
	if err == nil {
		return key, nil
	}
	k.d.RefreshIfOlder(ctx, k.client, jwksRefetchCooldown)
	return k.find(ctx, k.d.Current(), kid)
}

// VerifyOptions configures VerifyToken.
type VerifyOptions struct {
	// JWKSURL is one key set to use instead of the discovery document's jwks_uris. Ignored
	// when Keys is set.
	JWKSURL string
	// Issuer is the iss tokens must carry. Default: the discovery document's issuer; with
	// JWKSURL or Keys (no document is read), Issuer ("https://api.foxlogin.app").
	Issuer string
	// DiscoveryURL is where the discovery document is read from. Default: the
	// FOXLOGIN_BASE_URL environment variable, else https://api.foxlogin.app.
	DiscoveryURL string
	// AllowedHosts lets the discovery document name hosts outside foxlogin.app (see
	// ClientOptions.AllowedHosts).
	AllowedHosts []string
	// HTTPClient reads the discovery document and the key sets. Defaults to
	// http.DefaultClient.
	HTTPClient *http.Client
	// ApplicationID is compared against the token's aud claim (falling back to the legacy
	// app claim for tokens signed before aud existed) and is required by default: every
	// application in a region signs with the same region key, so a good signature alone
	// never says which application issued the token (fox-operations#3960). Leave it empty
	// and set MultiApp instead for a backend that deliberately serves more than one of your
	// own applications and compares SessionClaims.ApplicationID/Audience itself. Without
	// either, VerifyToken returns an *Error with code "missing_application_id".
	ApplicationID string
	// MultiApp explicitly opts out of the ApplicationID requirement, for a backend that
	// serves more than one of your own applications and checks the audience itself.
	// Verification still runs and returns claims; comparing the audience is the caller's
	// responsibility.
	MultiApp bool
	// Keys overrides the default (cached, network-fetching) key source. Inject a
	// NewStaticKeySource (Ed25519 keys) or NewStaticJWKS (both algorithms) in tests.
	Keys KeySource
	// Algorithm, when set (AlgEdDSA or AlgMLDSA44), is the token_alg of your application:
	// a token signed with any other algorithm is refused, even with a key from the Fox Login
	// key set. Set it to AlgMLDSA44 once your application signs with ML-DSA-44, so a token
	// signed with the region's Ed25519 key (which the key set still publishes) is not
	// accepted in its place. Empty: both algorithms are accepted.
	Algorithm string
}

func invalidToken(format string, args ...any) *Error {
	return &Error{Status: 401, Code: "invalid_token", Message: fmt.Sprintf(format, args...)}
}

// VerifyToken verifies a Fox Login access token and returns its claims.
//
// The key is chosen by the token's kid from the Fox Login key set, and the token is refused
// unless its alg is the algorithm that key was published with: EdDSA (Ed25519), or ML-DSA-44
// (FIPS 204, RFC 9964) for applications whose token_alg says so. A token cannot choose its own
// algorithm; "none", HS256, RS256 and everything else are refused. Then the issuer, the expiry
// (60 second leeway) and, optionally, the application id are checked. On failure it returns an
// *Error (status 401, code "invalid_token" or "wrong_application").
//
// A restricted token (a sign-in that still has requirements: a non-empty "req" claim) is never
// a signed-in user: it is refused with an *Error of status 403 and code
// "requirements_pending" (Details["requirements"] lists them), even when its signature is
// valid.
func VerifyToken(ctx context.Context, token string, opts VerifyOptions) (*SessionClaims, error) {
	keys := opts.Keys
	issuer := opts.Issuer
	if keys == nil && opts.JWKSURL != "" {
		keys = defaultKeySourceFor(opts.JWKSURL, opts.HTTPClient)
	}
	if keys == nil {
		// The key set of every region the discovery document lists, and its issuer.
		keys = &discoveryKeys{d: core.SharedDiscovery(opts.HTTPClient, opts.DiscoveryURL, opts.AllowedHosts), client: opts.HTTPClient, issuer: &issuer, fixed: opts.Issuer != ""}
	}
	if issuer == "" {
		issuer = Issuer
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, invalidToken("the token is not a signed JWT")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, invalidToken("the token's header is not base64url")
	}
	var header map[string]any
	if err := json.Unmarshal(headerJSON, &header); err != nil || header == nil {
		return nil, invalidToken("the token's header is not JSON")
	}
	alg, _ := header["alg"].(string)
	if alg != AlgEdDSA && alg != AlgMLDSA44 {
		return nil, invalidToken("the token's algorithm %q is not accepted (EdDSA or ML-DSA-44 only)", alg)
	}
	if _, ok := header["crit"]; ok {
		return nil, invalidToken("the token uses an extension that is not supported")
	}
	if _, ok := header["b64"]; ok {
		return nil, invalidToken("the token uses an extension that is not supported")
	}
	kid, _ := header["kid"].(string)
	if kid == "" {
		return nil, invalidToken("the token names no key (kid)")
	}
	if opts.Algorithm != "" && alg != opts.Algorithm {
		if opts.Algorithm != AlgEdDSA && opts.Algorithm != AlgMLDSA44 {
			return nil, &Error{Status: 0, Code: "invalid_option", Message: fmt.Sprintf("VerifyOptions.Algorithm %q is not EdDSA or ML-DSA-44", opts.Algorithm)}
		}
		return nil, invalidToken("the application's tokens are signed with %s; this token uses %s", opts.Algorithm, alg)
	}

	var key *VerificationKey
	if vks, ok := keys.(VerificationKeySource); ok {
		key, err = vks.VerificationKey(ctx, kid)
	} else {
		var pub ed25519.PublicKey
		if pub, err = keys.PublicKey(ctx, kid); err == nil {
			key = &VerificationKey{Alg: AlgEdDSA, Ed25519: pub}
		}
	}
	if err != nil {
		if fe, ok := err.(*Error); ok {
			return nil, fe
		}
		return nil, invalidToken("%v", err)
	}
	if key == nil || key.Alg != alg {
		return nil, invalidToken("the token's algorithm is not the algorithm of its key")
	}

	claims := &SessionClaims{}
	validation := []jwt.ParserOption{
		jwt.WithIssuer(issuer),
		jwt.WithLeeway(60 * time.Second),
		jwt.WithExpirationRequired(),
	}
	switch alg {
	case AlgEdDSA:
		if len(key.Ed25519) != ed25519.PublicKeySize {
			return nil, invalidToken("the Ed25519 key has the wrong length")
		}
		parser := jwt.NewParser(append(validation, jwt.WithValidMethods([]string{AlgEdDSA}))...)
		keyFunc := func(*jwt.Token) (any, error) { return key.Ed25519, nil }
		if _, err := parser.ParseWithClaims(token, claims, keyFunc); err != nil {
			return nil, invalidToken("%v", err)
		}
	case AlgMLDSA44:
		if err := verifyMLDSA44(key.MLDSA44, parts); err != nil {
			return nil, err
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			return nil, invalidToken("the token's payload is not base64url")
		}
		if err := json.Unmarshal(payload, claims); err != nil {
			return nil, invalidToken("the token's payload is not JSON claims: %v", err)
		}
		if err := jwt.NewValidator(validation...).Validate(claims); err != nil {
			return nil, invalidToken("%v", err)
		}
	}
	if claims.Subject == "" {
		return nil, invalidToken("the token has no subject")
	}

	if opts.ApplicationID != "" {
		got := claims.Audience
		if got == "" {
			got = claims.ApplicationID
		}
		if got != opts.ApplicationID {
			return nil, &Error{Status: 401, Code: "wrong_application", Message: "the token belongs to another application"}
		}
	} else if !opts.MultiApp {
		return nil, &Error{Status: 401, Code: "missing_application_id", Message: "pass ApplicationID (or MultiApp: true if this backend deliberately serves more than one of your applications)"}
	}
	if len(claims.Req) > 0 {
		return nil, &Error{
			Status:  403,
			Code:    core.CodeRequirementsPending,
			Message: "This sign-in still has requirements to meet; the token only works for meeting them.",
			Details: map[string]any{"requirements": append([]string{}, claims.Req...)},
		}
	}
	return claims, nil
}

// verifyMLDSA44 checks an RFC 9964 signature: pure ML-DSA-44 (FIPS 204) with an empty context
// over base64url(header) "." base64url(payload). The arithmetic is done by
// github.com/cloudflare/circl.
func verifyMLDSA44(publicKey []byte, parts []string) *Error {
	if len(publicKey) != mldsa44.PublicKeySize {
		return invalidToken("the ML-DSA-44 key has the wrong length")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return invalidToken("the token's signature is not base64url")
	}
	if len(signature) != mldsa44.SignatureSize {
		return invalidToken("the signature has the wrong length")
	}
	var pk mldsa44.PublicKey
	if err := pk.UnmarshalBinary(publicKey); err != nil {
		return invalidToken("the ML-DSA-44 key is not valid")
	}
	if !mldsa44.Verify(&pk, []byte(parts[0]+"."+parts[1]), nil, signature) {
		return invalidToken("the signature does not verify")
	}
	return nil
}

// FreshAuthOptions says how recently and how strongly the user must have authenticated.
type FreshAuthOptions struct {
	// MaxAge: the user must have authenticated (sign-in or StepUp) within this time. Zero
	// means not checked.
	MaxAge time.Duration
	// MFA: a second factor must have been passed in this session.
	MFA bool
	// MFAMaxAge: the second factor must have been passed within this time (implies MFA).
	// Zero means not checked.
	MFAMaxAge time.Duration
}

// RequireFreshAuth checks, before a sensitive action, the auth facts of verified claims. It
// returns an *Error with code "step_up_required" (status 403) and Details["factor"]
// "password" or "mfa" when they are not recent or strong enough; have the client call StepUp
// and send the request again with the new token. A token without auth_time is not fresh.
func RequireFreshAuth(claims *SessionClaims, opts FreshAuthOptions) error {
	need := func(factor, message string) error {
		return &Error{Status: 403, Code: "step_up_required", Message: message, Details: map[string]any{"factor": factor}}
	}
	if claims == nil {
		return need("password", "Confirm it is you to continue.")
	}
	now := time.Now().Unix()
	recent := func(at int64, limit time.Duration) bool {
		return at > 0 && now-at <= int64(limit/time.Second)
	}
	if opts.MaxAge > 0 && !recent(claims.AuthTime, opts.MaxAge) {
		return need("password", "Confirm it is you to continue.")
	}
	if opts.MFA || opts.MFAMaxAge > 0 {
		if !claims.MFA {
			return need("mfa", "This action needs two-factor authentication.")
		}
		if opts.MFAMaxAge > 0 && !recent(claims.MFATime, opts.MFAMaxAge) {
			return need("mfa", "Confirm your two-factor code to continue.")
		}
	}
	return nil
}
