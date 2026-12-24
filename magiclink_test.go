package foxlogin_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	foxlogin "github.com/METANETSOFT/foxlogin-go"
	"github.com/METANETSOFT/foxlogin-go/frontend"
	"github.com/METANETSOFT/foxlogin-go/frontend/magiclink"
	"github.com/METANETSOFT/foxlogin-go/internal/core"
)

const (
	magicStart   = "/v1/client/sign_in/magic_link"
	magicVerify  = "/v1/client/sign_in/magic_link/verify"
	magicCode    = "/v1/client/sign_in/magic_link/code"
	magicStorage = "foxlogin:pk_live_eu_x:magic"
	magicCB      = "https://app.example/cb"
)

func challengeOf(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// magicServer behaves like the real one: a link is bound to the challenge it was asked with.
// The links are fxm_1, fxm_2, ...; the code of every email is 123456.
type magicServer struct {
	*httptest.Server
	rec *recorder

	mu         sync.Mutex
	challenges map[string]string // token -> challenge
	tokens     int
	mfa        bool   // answer mfa_required
	failWith   string // refuse a good link or code with this code
}

func newMagicServer(t *testing.T) *magicServer {
	t.Helper()
	s := &magicServer{rec: &recorder{}, challenges: map[string]string{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := s.rec.add(r)
		s.mu.Lock()
		defer s.mu.Unlock()
		str := func(k string) string { v, _ := c.Body[k].(string); return v }
		answer := func() {
			switch {
			case s.failWith != "":
				fail(w, 403, s.failWith, nil)
			case s.mfa:
				writeJSON(w, 200, map[string]any{"status": "mfa_required", "mfa_token": "mfa_1", "factors": []string{"totp"}})
			default:
				writeJSON(w, 200, session(1, testUser()))
			}
		}
		switch r.URL.Path {
		case "/v1/client/app":
			writeJSON(w, 200, map[string]any{})
		case "/v1/client/locate":
			writeJSON(w, 200, map[string]any{"region": "EU", "host": "http://" + r.Host})
		case magicStart:
			if len(str("code_challenge")) != 43 {
				fail(w, 400, "invalid_code_challenge", nil)
				return
			}
			s.tokens++
			s.challenges["fxm_"+strconv.Itoa(s.tokens)] = str("code_challenge")
			writeJSON(w, 202, map[string]any{"status": "link_sent"})
		case magicVerify:
			want, ok := s.challenges[str("token")]
			if !ok {
				fail(w, 400, "invalid_link", nil)
				return
			}
			if v := str("code_verifier"); v == "" || challengeOf(v) != want {
				fail(w, 400, "link_other_browser", nil)
				return
			}
			if s.failWith == "" {
				delete(s.challenges, str("token"))
			}
			answer()
		case magicCode:
			for _, want := range s.challenges {
				if str("code") == "123456" && challengeOf(str("code_verifier")) == want {
					answer()
					return
				}
			}
			fail(w, 400, "invalid_code", nil)
		default:
			fail(w, 404, "not_found", nil)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *magicServer) client(t *testing.T, storage foxlogin.SessionStorage) *foxlogin.Client {
	t.Helper()
	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", BaseURL: s.URL, Storage: storage})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// clientCalls is how many calls to the end-user API were made (not the discovery document).
func (s *magicServer) clientCalls() int {
	s.rec.mu.Lock()
	defer s.rec.mu.Unlock()
	n := 0
	for _, c := range s.rec.calls {
		if strings.HasPrefix(c.Path, "/v1/client/") {
			n++
		}
	}
	return n
}

func returnOf(token string) url.Values {
	return url.Values{"fox_magic": {token}, "fox_region": {"eu"}}
}

type keptVerifier struct {
	V  string `json:"v"`
	At int64  `json:"at"`
}

func stored(t *testing.T, st foxlogin.SessionStorage) *keptVerifier {
	t.Helper()
	raw, ok, err := st.Get(context.Background(), magicStorage)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		return nil
	}
	var k keptVerifier
	if err := json.Unmarshal([]byte(raw), &k); err != nil {
		t.Fatalf("stored verifier is not JSON: %v", err)
	}
	return &k
}

func send(t *testing.T, c *foxlogin.Client) {
	t.Helper()
	r, err := c.SendMagicLink(context.Background(), foxlogin.SendMagicLinkInput{Email: "a@b.com", RedirectURI: magicCB})
	if err != nil || r.Status != "link_sent" {
		t.Fatalf("SendMagicLink = %+v, %v", r, err)
	}
}

func TestPKCEChallengeRFC7636AppendixB(t *testing.T) {
	const verifier, want = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if got := core.S256Challenge(verifier); got != want {
		t.Fatalf("challenge = %s", got)
	}
	p, err := frontend.NewPKCE()
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`).MatchString(p.CodeVerifier) || p.CodeChallenge != challengeOf(p.CodeVerifier) {
		t.Fatal("a PKCE pair does not match")
	}
}

func TestMagicLinkStoresTheVerifierAndSignsIn(t *testing.T) {
	s := newMagicServer(t)
	st := foxlogin.NewMemoryStorage()
	c := s.client(t, st)
	ctx := context.Background()

	before := time.Now().UnixMilli()
	send(t, c)
	k := stored(t, st)
	if k == nil || len(k.V) != 43 || k.At < before || k.At > time.Now().UnixMilli() {
		t.Fatalf("stored = %+v", k)
	}
	got := s.rec.last(t, magicStart)
	if got.Body["code_challenge"] != challengeOf(k.V) || got.Body["email"] != "a@b.com" || got.Body["redirect_uri"] != magicCB || len(got.Body) != 3 {
		t.Fatalf("send body = %v", got.Body)
	}

	// The combined client's HandleRedirect, with no state.
	out, err := c.HandleRedirect(ctx, returnOf("fxm_1"), "")
	if err != nil || out == nil || out.Status != "signed_in" || out.SignIn.User == nil {
		t.Fatalf("HandleRedirect = %+v, %v", out, err)
	}
	if got := s.rec.last(t, magicVerify); got.Body["code_verifier"] != k.V || got.Body["token"] != "fxm_1" || len(got.Body) != 2 {
		t.Fatalf("verify body = %v", got.Body)
	}
	if stored(t, st) != nil {
		t.Fatal("the verifier was kept after a sign-in")
	}
	wantToken(t, c, "at1")
}

func TestMagicLinkSecondSendKeepsTheVerifier(t *testing.T) {
	s := newMagicServer(t)
	st := foxlogin.NewMemoryStorage()
	c := s.client(t, st)
	ctx := context.Background()

	send(t, c)
	first := stored(t, st)
	// Asked ten minutes ago: still live, and the 15 minutes start again.
	raw, _ := json.Marshal(keptVerifier{V: first.V, At: time.Now().Add(-10 * time.Minute).UnixMilli()})
	_ = st.Set(ctx, magicStorage, string(raw))
	send(t, c)
	second := stored(t, st)
	if second.V != first.V || time.Now().UnixMilli()-second.At > 60_000 {
		t.Fatal("the second request did not keep the verifier and renew its time")
	}
	// The first link still works.
	if out, err := magiclink.HandleRedirect(ctx, c.FoxLoginFrontend, returnOf("fxm_1")); err != nil || out.Status != "signed_in" {
		t.Fatalf("first link = %+v, %v", out, err)
	}
}

func TestMagicLinkRequestsAtTheSameTimeShareOneVerifier(t *testing.T) {
	s := newMagicServer(t)
	c := s.client(t, nil)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = c.SendMagicLink(context.Background(), foxlogin.SendMagicLinkInput{Email: "a@b.com", RedirectURI: magicCB})
		}()
	}
	wg.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]bool{}
	for _, ch := range s.challenges {
		seen[ch] = true
	}
	if len(s.challenges) != 8 || len(seen) != 1 {
		t.Fatalf("%d links with %d challenges", len(s.challenges), len(seen))
	}
}

func TestMagicLinkExpiredOrMalformedVerifierIsNone(t *testing.T) {
	ctx := context.Background()
	old := strings.Repeat("a", 43)
	expired, _ := json.Marshal(keptVerifier{V: old, At: time.Now().Add(-15 * time.Minute).UnixMilli()})
	for name, raw := range map[string]string{
		"expired": string(expired), "not json": "nope", "empty": "", "no time": `{"v":"` + old + `"}`, "other types": `{"v":1,"at":"x"}`,
	} {
		t.Run(name, func(t *testing.T) {
			s := newMagicServer(t)
			st := foxlogin.NewMemoryStorage()
			c := s.client(t, st)
			_ = st.Set(ctx, magicStorage, raw)

			_, err := c.SignInWithMagicLinkCode(ctx, foxlogin.SignInWithMagicLinkCodeInput{Email: "a@b.com", Code: "123456"})
			assertCodeStatus(t, err, foxlogin.CodeMagicLinkNotStarted, 0)
			if n := s.clientCalls(); n != 0 {
				t.Fatalf("%d calls were made", n)
			}

			send(t, c)
			if k := stored(t, st); k == nil || k.V == old || len(k.V) != 43 {
				t.Fatal("the verifier was not replaced")
			}
		})
	}
}

func TestMagicLinkCode(t *testing.T) {
	s := newMagicServer(t)
	st := foxlogin.NewMemoryStorage()
	c := s.client(t, st)
	ctx := context.Background()

	_, err := c.SignInWithMagicLinkCode(ctx, foxlogin.SignInWithMagicLinkCodeInput{Email: "a@b.com", Code: "123456"})
	assertCodeStatus(t, err, "magic_link_not_started", 0)
	var fe *foxlogin.Error
	if !errors.As(err, &fe) || fe.Retryable || fe.Message != "This browser did not ask for a sign-in link, or asked more than 15 minutes ago. Send a new link." {
		t.Fatalf("err = %+v", err)
	}
	if n := s.clientCalls(); n != 0 {
		t.Fatalf("%d calls were made", n)
	}

	send(t, c)
	k := stored(t, st)
	_, err = c.SignInWithMagicLinkCode(ctx, foxlogin.SignInWithMagicLinkCodeInput{Email: "a@b.com", Code: "000000"})
	assertCodeStatus(t, err, "invalid_code", 400)
	if stored(t, st) == nil {
		t.Fatal("the verifier was removed after a wrong code")
	}
	res, err := c.SignInWithMagicLinkCode(ctx, foxlogin.SignInWithMagicLinkCodeInput{Email: "a@b.com", Code: "123456"})
	if err != nil || res.Status != "signed_in" {
		t.Fatalf("SignInWithMagicLinkCode = %+v, %v", res, err)
	}
	if got := s.rec.last(t, magicCode); got.Body["code_verifier"] != k.V || got.Body["email"] != "a@b.com" || got.Body["code"] != "123456" || len(got.Body) != 3 {
		t.Fatalf("code body = %v", got.Body)
	}
	if stored(t, st) != nil {
		t.Fatal("the verifier was kept after a sign-in")
	}
}

func TestMagicLinkVerifierIsKeptOnAnErrorAndRemovedOnMfa(t *testing.T) {
	s := newMagicServer(t)
	st := foxlogin.NewMemoryStorage()
	c := s.client(t, st)
	ctx := context.Background()
	send(t, c)

	s.failWith = "account_locked"
	if _, err := c.HandleRedirect(ctx, returnOf("fxm_1"), ""); !foxlogin.HasCode(err, "account_locked") {
		t.Fatalf("err = %v", err)
	}
	if stored(t, st) == nil {
		t.Fatal("the verifier was removed after an error")
	}
	s.failWith, s.mfa = "", true
	out, err := c.HandleRedirect(ctx, returnOf("fxm_1"), "")
	if err != nil || out.Status != "mfa_required" || out.SignIn.MFAToken != "mfa_1" {
		t.Fatalf("HandleRedirect = %+v, %v", out, err)
	}
	if stored(t, st) != nil {
		t.Fatal("the verifier was kept after the link was used")
	}
}

func TestMagicLinkInAnotherClient(t *testing.T) {
	s := newMagicServer(t)
	st := foxlogin.NewMemoryStorage()
	first := s.client(t, st)
	ctx := context.Background()
	send(t, first)

	// A client with its own storage did not ask: an error, and the link stays usable.
	_, err := s.client(t, nil).HandleRedirect(ctx, returnOf("fxm_1"), "")
	assertCodeStatus(t, err, foxlogin.CodeLinkOtherBrowser, 400)
	if got := s.rec.last(t, magicVerify); len(got.Body) != 1 || got.Body["token"] != "fxm_1" {
		t.Fatalf("verify body = %v", got.Body)
	}

	// A second client on the same storage finds the verifier.
	out, err := s.client(t, st).HandleRedirect(ctx, returnOf("fxm_1"), "")
	if err != nil || out.Status != "signed_in" {
		t.Fatalf("HandleRedirect = %+v, %v", out, err)
	}
	if stored(t, st) != nil {
		t.Fatal("the verifier was kept after a sign-in")
	}
}

func TestMagicLinkWithACallerKeptVerifier(t *testing.T) {
	s := newMagicServer(t)
	ctx := context.Background()
	pkce, err := foxlogin.NewPKCE()
	if err != nil {
		t.Fatal(err)
	}
	st := foxlogin.NewMemoryStorage()
	c := s.client(t, st)
	ask := func() {
		t.Helper()
		if _, err := c.SendMagicLink(ctx, foxlogin.SendMagicLinkInput{Email: "a@b.com", RedirectURI: magicCB, CodeChallenge: pkce.CodeChallenge}); err != nil {
			t.Fatal(err)
		}
		if got := s.rec.last(t, magicStart); got.Body["code_challenge"] != pkce.CodeChallenge {
			t.Fatal("the caller's challenge was not sent")
		}
	}

	ask()
	out, err := s.client(t, nil).HandleMagicLinkRedirect(ctx, returnOf("fxm_1"), pkce.CodeVerifier)
	if err != nil || out.Status != "signed_in" {
		t.Fatalf("HandleMagicLinkRedirect = %+v, %v", out, err)
	}
	ask()
	if res, err := s.client(t, nil).SignInWithMagicLink(ctx, foxlogin.SignInWithMagicLinkInput{Token: "fxm_2", Region: "eu", CodeVerifier: pkce.CodeVerifier}); err != nil || res.Status != "signed_in" {
		t.Fatalf("SignInWithMagicLink = %+v, %v", res, err)
	}
	ask()
	if res, err := s.client(t, nil).SignInWithMagicLinkCode(ctx, foxlogin.SignInWithMagicLinkCodeInput{Email: "a@b.com", Code: "123456", CodeVerifier: pkce.CodeVerifier}); err != nil || res.Status != "signed_in" {
		t.Fatalf("SignInWithMagicLinkCode = %+v, %v", res, err)
	}
	if stored(t, st) != nil {
		t.Fatal("a verifier was stored")
	}

	// A verifier this client stored for another link is left alone.
	send(t, c)
	own := stored(t, st)
	ask()
	if out, err := magiclink.HandleRedirectWithVerifier(ctx, c.FoxLoginFrontend, returnOf("fxm_5"), pkce.CodeVerifier); err != nil || out.Status != "signed_in" {
		t.Fatalf("HandleRedirectWithVerifier = %+v, %v", out, err)
	}
	if k := stored(t, st); k == nil || *k != *own {
		t.Fatal("a call with the caller's verifier changed the stored one")
	}
	if out, err := c.HandleMagicLinkRedirect(ctx, url.Values{"fox_code": {"c"}}, "v"); out != nil || err != nil {
		t.Fatalf("HandleMagicLinkRedirect(social) = %+v, %v", out, err)
	}
}

type brokenStorage struct{ foxlogin.SessionStorage }

func (brokenStorage) Set(context.Context, string, string) error { return errors.New("disk full") }

func TestMagicLinkIsNotAskedForWhenTheVerifierCannotBeStored(t *testing.T) {
	s := newMagicServer(t)
	c := s.client(t, brokenStorage{foxlogin.NewMemoryStorage()})
	_, err := c.SendMagicLink(context.Background(), foxlogin.SendMagicLinkInput{Email: "a@b.com", RedirectURI: magicCB})
	assertCodeStatus(t, err, "storage_error", 0)
	if s.tokens != 0 {
		t.Fatal("a link was asked for that nobody could use")
	}
}

func TestMagicLinkCodeGoesToTheRegionOfTheEmail(t *testing.T) {
	trUser := testUser()
	trUser.ID, trUser.Region = "usr_tr_1", "TR"
	rt := &regionTransport{handler: func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/client/app":
			writeJSON(w, 200, map[string]any{})
		case "/v1/client/locate":
			writeJSON(w, 200, map[string]any{"region": "TR", "host": "https://tr.auth.foxlogin.app"})
		case magicStart:
			writeJSON(w, 202, map[string]any{"status": "link_sent"})
		case magicCode:
			writeJSON(w, 200, session(1, trUser))
		default:
			fail(w, 404, "not_found", nil)
		}
	}}
	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: &http.Client{Transport: rt}})
	send(t, c)
	res, err := c.SignInWithMagicLinkCode(context.Background(), foxlogin.SignInWithMagicLinkCodeInput{Email: "a@b.com", Code: "123456"})
	if err != nil || res.User.ID != "usr_tr_1" {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if !rt.called("tr.auth.foxlogin.app"+magicStart) || !rt.called("tr.auth.foxlogin.app"+magicCode) || rt.called("eu.auth.foxlogin.app"+magicCode) {
		t.Fatalf("calls = %v", rt.calls)
	}
}
