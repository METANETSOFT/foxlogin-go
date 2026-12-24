package core

import (
	"context"
	"sync"
	"time"
)

// Frontend is what the feature packages (frontend/social, frontend/passkeys, ...) use of the
// core client beyond its public methods: the session store, host routing and the post/send
// helpers. The frontend package implements it and registers it with RegisterFrontend, so it
// stays off the public API of FoxLoginFrontend.
type Frontend interface {
	Key() string
	Post(ctx context.Context, path string, body, out any) error
	PostTo(ctx context.Context, host, path string, body, out any) error
	EntryHost(ctx context.Context) string
	EntryHostNow() string
	HostOf(ctx context.Context, region string) string
	HostOfToken(ctx context.Context, token, prefix string) string
	HostForEmail(ctx context.Context, email string) (string, error)
	HostForPhone(ctx context.Context, phone string) (string, error)
	WrongRegionHost(err error) string
	PostFollowingRegion(ctx context.Context, host, path string, body, out any) (string, error)
	CompleteSignIn(ctx context.Context, host, path string, body map[string]any) (*SignInResult, error)
	Authed(ctx context.Context, method, path string, body, out any) error
	MfaCall(ctx context.Context, path string, body map[string]any, mfaToken string, out any) error
	MfaHost(mfaToken string) string
	TakeMfaHost(mfaToken string) string
	Save(ctx context.Context, user User, t TokenPair, host string) error
	ReplaceAccess(ctx context.Context, accessToken string, expiresIn int64, sessionID string) error
	// SessionID is the server session id of the stored session ("" when signed out or stored
	// by an SDK older than 0.10).
	SessionID(ctx context.Context) (string, error)
	Discovery() *Discovery
	// Storage is the client's session storage, StorageKey the key the session is stored under.
	Storage() SessionStorage
	StorageKey() string
	// MagicLinkMu guards the stored magic-link verifier, so requests made at the same time
	// share one verifier.
	MagicLinkMu() *sync.Mutex
}

var frontendOf func(any) Frontend

// RegisterFrontend is called once by the frontend package.
func RegisterFrontend(f func(any) Frontend) { frontendOf = f }

// FrontendOf returns the internals of a *frontend.FoxLoginFrontend.
func FrontendOf(fox any) Frontend { return frontendOf(fox) }

// Test hooks, set by the server package (the root package's export_test.go uses them).
var (
	// ServerDiscoveryOf returns the discovery cache of a *server.FoxLoginServer.
	ServerDiscoveryOf func(any) (*Discovery, bool)
	// AgeJWKSCache makes a *server.JWKSKeySource's key set look fetched d earlier.
	AgeJWKSCache func(j any, d time.Duration)
	// VerifyMLDSA44 is the server package's ML-DSA-44 signature check.
	VerifyMLDSA44 func(publicKey []byte, parts []string) *Error
)
