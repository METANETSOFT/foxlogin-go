package social

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/METANETSOFT/foxlogin-go/frontend"
	"github.com/METANETSOFT/foxlogin-go/internal/core"
)

// life is how long state and verifier are kept after the last start.
const life = 15 * time.Minute

// pending is the started sign-in, under "<storage key>:social".
type pending struct {
	S  string `json:"s"`
	V  string `json:"v"`
	At int64  `json:"at"` // unix milliseconds
}

func pendingKey(c core.Frontend) string { return c.StorageKey() + ":social" }

// kept returns the live started sign-in; nil when there is none or the storage fails.
func kept(ctx context.Context, c core.Frontend) *pending {
	raw, ok, err := c.Storage().Get(ctx, pendingKey(c))
	var p pending
	if err != nil || !ok || json.Unmarshal([]byte(raw), &p) != nil || p.S == "" || p.V == "" ||
		time.Now().UnixMilli()-p.At >= life.Milliseconds() {
		return nil
	}
	return &p
}

// prepare returns the state and code_challenge of a start URL and keeps what the return needs.
// With a caller's challenge nothing is kept. A live state and verifier are reused, so a page
// that builds one URL per provider button keeps all of them valid. When nothing can be made or
// stored, the return fails closed with invalid_state.
func prepare(c core.Frontend, state, challenge string) (string, string) {
	if challenge != "" {
		return state, challenge
	}
	ctx := context.Background()
	mu := c.MagicLinkMu()
	mu.Lock()
	defer mu.Unlock()
	p := kept(ctx, c)
	if p == nil {
		pkce, err := frontend.NewPKCE()
		raw := make([]byte, 24)
		if err == nil {
			_, err = rand.Read(raw)
		}
		if err != nil {
			return state, ""
		}
		p = &pending{S: base64.RawURLEncoding.EncodeToString(raw), V: pkce.CodeVerifier}
	}
	if state != "" {
		p.S = state
	}
	p.At = time.Now().UnixMilli()
	if raw, err := json.Marshal(p); err == nil {
		_ = c.Storage().Set(ctx, pendingKey(c), string(raw))
	}
	return p.S, core.S256Challenge(p.V)
}
