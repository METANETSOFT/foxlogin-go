package foxlogin_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	foxlogin "github.com/METANETSOFT/foxlogin-go"
)

// Calls after sign-in go to the region the account lives in. Two regions answer; the
// publishable key is an EU key (the entry host is EU) and the account lives in TR. A TR access
// token is not valid at the EU host (each region signs with its own key), so EU answers every
// call made with it 401 invalid_token, as the server does.

const (
	euRegionHost = "eu.auth.foxlogin.app"
	trRegionHost = "tr.auth.foxlogin.app"
)

func b64u(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func trAccessToken(n int) string {
	return b64u(`{"alg":"EdDSA","kid":"tr-v1"}`) + "." + b64u(fmt.Sprintf(`{"sub":"usr_tr_1","rgn":"TR","n":%d}`, n)) + ".sig"
}

func trUserJSON(region, id string) string {
	return fmt.Sprintf(`{"id":%q,"region":%q,"email":"elif@example.com","email_verified":true,"name":"Elif","country":"TR","status":"active","labels":{},"created_at":"2026-12-02T00:00:00Z","last_sign_in_at":null}`, id, region)
}

func trPairJSON(n int) string {
	return fmt.Sprintf(`"session_id":"ses_tr_1","access_token":%q,"refresh_token":"rt%d","token_type":"Bearer","expires_in":600`, trAccessToken(n), n)
}

type regionCall struct {
	host, path string
	signedIn   bool
}

// twoRegions is a fake EU + TR network. With wrongRegion EU answers calls after sign-in
// 409 wrong_region instead of 401 invalid_token.
type twoRegions struct {
	mu          sync.Mutex
	calls       []regionCall
	wrongRegion bool
}

func (f *twoRegions) signedInHosts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var hosts []string
	for _, c := range f.calls {
		if c.signedIn {
			hosts = append(hosts, c.host)
		}
	}
	return hosts
}

func (f *twoRegions) RoundTrip(r *http.Request) (*http.Response, error) {
	path, host := r.URL.Path, r.URL.Host
	signedIn := r.Header.Get("Authorization") != "" || path == "/v1/client/token" || path == "/v1/client/sign_out"
	f.mu.Lock()
	f.calls = append(f.calls, regionCall{host, path, signedIn})
	f.mu.Unlock()
	status, body := f.answer(r.Method, path, host, signedIn)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    r,
	}, nil
}

func (f *twoRegions) answer(method, path, host string, signedIn bool) (int, string) {
	switch {
	case path == "/v1/client/app":
		return 200, `{"id":"app_1","name":"Demo","region":"EU","regions":{"hosts":{"EU":"https://eu.auth.foxlogin.app","TR":"https://tr.auth.foxlogin.app"},"countries":{"TR":"TR"},"default":"EU"}}`
	case path == "/v1/client/locate":
		return 200, `{"region":"TR","host":"https://tr.auth.foxlogin.app"}`
	case host == euRegionHost && signedIn:
		if f.wrongRegion {
			return 409, `{"error":{"code":"wrong_region","message":"other region","region":"EU","details":{"region":"TR","host":"https://tr.auth.foxlogin.app"}}}`
		}
		return 401, `{"error":{"code":"invalid_token","message":"invalid"}}`
	case host != trRegionHost:
		return 500, fmt.Sprintf(`{"error":{"code":"unexpected_host","message":"%s reached %s"}}`, path, host)
	}
	switch method + " " + path {
	case "POST /v1/client/sign_in":
		return 200, `{"status":"mfa_required","mfa_token":"mfa_1","factors":["totp"]}`
	case "POST /v1/client/sign_in/mfa":
		return 200, `{"user":` + trUserJSON("TR", "usr_tr_1") + `,` + trPairJSON(1) + `}`
	case "GET /v1/client/profile", "PATCH /v1/client/profile":
		return 200, trUserJSON("TR", "usr_tr_1")
	case "POST /v1/client/step_up":
		return 200, fmt.Sprintf(`{"session_id":"ses_tr_1","access_token":%q,"expires_in":600,"auth_time":1,"amr":["pwd"],"mfa":false}`, trAccessToken(2))
	case "POST /v1/client/mfa/totp/setup":
		return 200, `{"secret":"S","otpauth_url":"otpauth://x"}`
	case "POST /v1/client/mfa/totp/enable":
		return 200, `{"recovery_codes":["r1"]}`
	case "POST /v1/client/mfa/sms/setup", "POST /v1/client/mfa/sms/send":
		return 202, `{"status":"code_sent"}`
	case "POST /v1/client/passkeys/register/start":
		return 200, `{"passkey_token":"pkt_1","options":{"publicKey":{}},"expires_in":300}`
	case "GET /v1/client/passkeys":
		return 200, `{"data":[]}`
	case "POST /v1/client/token":
		return 200, `{` + trPairJSON(3) + `}`
	case "POST /v1/client/sign_out":
		return 204, ``
	}
	return 404, fmt.Sprintf(`{"error":{"code":"not_found","message":"%s %s"}}`, method, path)
}

// storedSession returns storage holding a session as an earlier version stored it.
func storedSession(t *testing.T, host, user, accessToken string) foxlogin.SessionStorage {
	t.Helper()
	hostField := ""
	if host != "" {
		hostField = fmt.Sprintf(`"host":%q,`, host)
	}
	expires := time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339Nano)
	s := foxlogin.NewMemoryStorage()
	raw := fmt.Sprintf(`{%s"user":%s,"refresh_token":"rt0","access_token":%q,"expires_at":%q,"session_id":"ses_tr_1"}`, hostField, user, accessToken, expires)
	if err := s.Set(context.Background(), "foxlogin:pk_live_eu_x", raw); err != nil {
		t.Fatal(err)
	}
	return s
}

func regionClient(t *testing.T, f *twoRegions, storage foxlogin.SessionStorage) *foxlogin.Client {
	t.Helper()
	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: &http.Client{Transport: f}, Storage: storage})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func useAccount(t *testing.T, ctx context.Context, fox *foxlogin.Client) {
	t.Helper()
	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	_, err := fox.GetProfile(ctx)
	must("GetProfile", err)
	name := "Elif K."
	_, err = fox.UpdateProfile(ctx, foxlogin.UpdateProfileInput{Name: &name})
	must("UpdateProfile", err)
	_, err = fox.StepUp(ctx, foxlogin.StepUpInput{Password: "pw"})
	must("StepUp", err)
	_, err = fox.SetupTotp(ctx, foxlogin.SetupTotpInput{})
	must("SetupTotp", err)
	_, err = fox.EnableTotp(ctx, foxlogin.EnableTotpInput{Code: "123456"})
	must("EnableTotp", err)
	_, err = fox.SetupSmsMfa(ctx, foxlogin.SetupSmsMfaInput{Phone: "+905321234567"})
	must("SetupSmsMfa", err)
	_, err = fox.SendSmsMfaCode(ctx)
	must("SendSmsMfaCode", err)
	_, err = fox.StartPasskeyRegistration(ctx)
	must("StartPasskeyRegistration", err)
	_, err = fox.ListPasskeys(ctx)
	must("ListPasskeys", err)
	tok, err := fox.Refresh(ctx)
	must("Refresh", err)
	if tok == "" {
		t.Fatal("refresh signed out")
	}
	must("SignOut", fox.SignOut(ctx))
}

func onlyHost(t *testing.T, hosts []string, want string) {
	t.Helper()
	if len(hosts) == 0 {
		t.Fatal("no calls after sign-in")
	}
	for _, h := range hosts {
		if h != want {
			t.Fatalf("calls after sign-in reached %v, want only %s", hosts, want)
		}
	}
}

func TestRegionsTRAccountThroughEUKeyUsesTRAfterSignIn(t *testing.T) {
	ctx := context.Background()
	f := &twoRegions{}
	fox := regionClient(t, f, nil)
	r, err := fox.SignIn(ctx, foxlogin.SignInInput{Email: "elif@example.com", Password: "pw"})
	if err != nil || !r.MFARequired {
		t.Fatalf("sign in: %+v %v", r, err)
	}
	if _, err := fox.VerifyMfa(ctx, foxlogin.VerifyMfaInput{MFAToken: "mfa_1", Code: "123456"}); err != nil {
		t.Fatal(err)
	}
	if got := fox.AccountHost(ctx); got != "https://"+trRegionHost {
		t.Fatalf("AccountHost = %s", got)
	}
	useAccount(t, ctx, fox)
	if n := len(f.signedInHosts()); n < 11 {
		t.Fatalf("only %d calls after sign-in", n)
	}
	onlyHost(t, f.signedInHosts(), trRegionHost)
}

func TestRegionsStoredTRSessionWithEUHostIsUsedAtTR(t *testing.T) {
	f := &twoRegions{}
	fox := regionClient(t, f, storedSession(t, "https://"+euRegionHost, trUserJSON("TR", "usr_tr_1"), trAccessToken(0)))
	useAccount(t, context.Background(), fox)
	onlyHost(t, f.signedInHosts(), trRegionHost)
}

func TestRegionsTokenRgnThenUserIDNameTheRegion(t *testing.T) {
	for _, access := range []string{trAccessToken(0), "opaque"} {
		ctx := context.Background()
		f := &twoRegions{}
		fox := regionClient(t, f, storedSession(t, "", trUserJSON("", "usr_tr_1"), access))
		if _, err := fox.StepUp(ctx, foxlogin.StepUpInput{Password: "pw"}); err != nil {
			t.Fatal(err)
		}
		if _, err := fox.SetupTotp(ctx, foxlogin.SetupTotpInput{}); err != nil {
			t.Fatal(err)
		}
		onlyHost(t, f.signedInHosts(), trRegionHost)
	}
}

func TestRegionsWrongRegionIsFollowedOnceAndRemembered(t *testing.T) {
	ctx := context.Background()
	f := &twoRegions{wrongRegion: true}
	fox := regionClient(t, f, storedSession(t, "https://"+euRegionHost, trUserJSON("", "usr_1"), "opaque"))
	if _, err := fox.StepUp(ctx, foxlogin.StepUpInput{Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.signedInHosts(), ","); got != euRegionHost+","+trRegionHost {
		t.Fatalf("hosts %s", got)
	}
	if _, err := fox.SetupTotp(ctx, foxlogin.SetupTotpInput{}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.signedInHosts(), ","); got != euRegionHost+","+trRegionHost+","+trRegionHost {
		t.Fatalf("the learned host is not used directly: %s", got)
	}
	// Another error is not retried.
	other := regionClient(t, &twoRegions{}, storedSession(t, "https://"+euRegionHost, trUserJSON("", "usr_1"), "opaque"))
	_, err := other.StepUp(ctx, foxlogin.StepUpInput{Password: "pw"})
	var fe *foxlogin.Error
	if !errors.As(err, &fe) || fe.Code != "invalid_token" {
		t.Fatalf("want invalid_token, got %v", err)
	}
}
