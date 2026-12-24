package frontend

import (
	"context"
	"sync"

	"github.com/METANETSOFT/foxlogin-go/internal/core"
)

// internals exposes the unexported helpers of the client to the feature packages through
// core.Frontend, without adding them to FoxLoginFrontend's public methods.
type internals struct{ c *FoxLoginFrontend }

func init() {
	core.RegisterFrontend(func(x any) core.Frontend { return internals{x.(*FoxLoginFrontend)} })
}

func (i internals) Key() string { return i.c.key }
func (i internals) Post(ctx context.Context, path string, body, out any) error {
	return i.c.post(ctx, path, body, out)
}
func (i internals) PostTo(ctx context.Context, host, path string, body, out any) error {
	return i.c.postTo(ctx, host, path, body, out)
}
func (i internals) EntryHost(ctx context.Context) string { return i.c.entryHost(ctx) }
func (i internals) EntryHostNow() string                 { return i.c.entryHostNow() }
func (i internals) HostOf(ctx context.Context, region string) string {
	return i.c.hostOf(ctx, region)
}
func (i internals) HostOfToken(ctx context.Context, token, prefix string) string {
	return i.c.hostOfToken(ctx, token, prefix)
}
func (i internals) HostForEmail(ctx context.Context, email string) (string, error) {
	return i.c.hostForEmail(ctx, email)
}
func (i internals) HostForPhone(ctx context.Context, phone string) (string, error) {
	return i.c.hostForPhone(ctx, phone)
}
func (i internals) WrongRegionHost(err error) string { return i.c.wrongRegionHost(err) }
func (i internals) PostFollowingRegion(ctx context.Context, host, path string, body, out any) (string, error) {
	return i.c.postFollowingRegion(ctx, host, path, body, out)
}
func (i internals) CompleteSignIn(ctx context.Context, host, path string, body map[string]any) (*SignInResult, error) {
	return i.c.completeSignIn(ctx, host, path, body)
}
func (i internals) Authed(ctx context.Context, method, path string, body, out any) error {
	return i.c.authed(ctx, method, path, body, out)
}
func (i internals) MfaCall(ctx context.Context, path string, body map[string]any, mfaToken string, out any) error {
	return i.c.mfaCall(ctx, path, body, mfaToken, out)
}
func (i internals) MfaHost(mfaToken string) string     { return i.c.mfaHost(mfaToken) }
func (i internals) TakeMfaHost(mfaToken string) string { return i.c.takeMfaHost(mfaToken) }
func (i internals) Save(ctx context.Context, user User, t TokenPair, host string) error {
	return i.c.save(ctx, user, t, host)
}
func (i internals) ReplaceAccess(ctx context.Context, accessToken string, expiresIn int64, sessionID string) error {
	return i.c.replaceAccess(ctx, accessToken, expiresIn, sessionID)
}
func (i internals) SessionID(ctx context.Context) (string, error) {
	if err := i.c.ensureLoaded(ctx); err != nil {
		return "", err
	}
	i.c.mu.Lock()
	defer i.c.mu.Unlock()
	if i.c.session == nil {
		return "", nil
	}
	return i.c.session.SessionID, nil
}
func (i internals) Discovery() *core.Discovery { return i.c.discovery }
func (i internals) Storage() SessionStorage    { return i.c.storage }
func (i internals) StorageKey() string         { return i.c.storageKey }
func (i internals) MagicLinkMu() *sync.Mutex   { return &i.c.magicLinkMu }
