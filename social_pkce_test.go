package foxlogin_test

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/METANETSOFT/foxlogin-go"
	"github.com/METANETSOFT/foxlogin-go/frontend/social"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// fox-operations#4043: social sign-in always has state and PKCE, and a return this client did
// not start signs nobody in.
func TestSocialStateAndPKCE(t *testing.T) {
	var sent []string
	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if !strings.HasSuffix(r.URL.Path, "/v1/client/oauth/token") {
			return &http.Response{StatusCode: 404, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
		}
		b, _ := io.ReadAll(r.Body)
		sent = append(sent, string(b))
		return &http.Response{StatusCode: 400, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"error":{"code":"stop","message":"stop"}}`))}, nil
	})}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	refused := func(q url.Values, state string) {
		t.Helper()
		if _, err := c.HandleRedirect(ctx, q, state); !foxlogin.HasCode(err, "invalid_state") {
			t.Fatalf("%v: %v, want invalid_state", q, err)
		}
	}
	// Nothing started: nothing to check a return against.
	refused(url.Values{"fox_code": {"attacker"}}, "")
	refused(url.Values{"fox_status": {"country_required"}, "fox_ticket": {"t"}}, "")

	start := func(raw string) url.Values {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u.Query()
	}
	first := start(c.GoogleSignInURL(foxlogin.GoogleSignInURLInput{RedirectURI: "https://a.example/cb"}))
	other, err := c.OAuthSignInURL(foxlogin.OAuthSignInURLInput{Provider: "github", RedirectURI: "https://a.example/cb"})
	if err != nil {
		t.Fatal(err)
	}
	second := start(other)
	if first.Get("state") == "" || first.Get("state") != second.Get("state") || len(first.Get("code_challenge")) != 43 ||
		first.Get("code_challenge") != second.Get("code_challenge") || first.Get("code_challenge_method") != "S256" {
		t.Fatalf("start queries: %v / %v", first, second)
	}
	refused(url.Values{"fox_code": {"attacker"}}, "")
	refused(url.Values{"fox_code": {"attacker"}, "state": {"guess"}}, "")
	if len(sent) != 0 {
		t.Fatalf("a refused return reached the server: %v", sent)
	}

	// The SDK's own return sends the kept verifier.
	_, err = c.HandleRedirect(ctx, url.Values{"fox_code": {"c1"}, "state": {first.Get("state")}}, "")
	if !foxlogin.HasCode(err, "stop") || len(sent) != 1 || !strings.Contains(sent[0], `"code_verifier":"`) {
		t.Fatalf("err = %v, sent = %v", err, sent)
	}
	// A backend keeps both per visitor.
	q := start(c.GoogleSignInURL(foxlogin.GoogleSignInURLInput{RedirectURI: "https://a.example/cb", State: "s1", CodeChallenge: "caller-challenge"}))
	if q.Get("state") != "s1" || q.Get("code_challenge") != "caller-challenge" {
		t.Fatalf("caller values: %v", q)
	}
	_, err = social.HandleRedirectWithVerifier(ctx, c.FoxLoginFrontend, url.Values{"fox_code": {"c2"}, "state": {"s1"}}, "s1", "caller-verifier")
	if !foxlogin.HasCode(err, "stop") || !strings.Contains(sent[1], `"code_verifier":"caller-verifier"`) {
		t.Fatalf("err = %v, sent = %v", err, sent)
	}
}
