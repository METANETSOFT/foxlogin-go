package foxlogin_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"testing"

	foxlogin "github.com/METANETSOFT/foxlogin-go"
	"github.com/METANETSOFT/foxlogin-go/frontend"
	"github.com/METANETSOFT/foxlogin-go/frontend/magiclink"
	"github.com/METANETSOFT/foxlogin-go/frontend/passkeys"
	"github.com/METANETSOFT/foxlogin-go/frontend/sms"
	"github.com/METANETSOFT/foxlogin-go/frontend/social"
	"github.com/METANETSOFT/foxlogin-go/server"
)

// featureMethods are methods of the all-in-one Client that live in a feature package.
var featureMethods = []string{
	"StartPasskeyRegistration", "ListPasskeys", "GoogleSignInURL", "OAuthSignInURL", "HandleRedirect",
	"SendMagicLink", "SignInWithMagicLink", "SignInWithMagicLinkCode", "HandleMagicLinkRedirect", "SetupTotp", "EnableSmsMfa", "StepUp", "SendSmsCode",
	"SignInWithSms", "HostedSignInURL", "HandleHostedRedirect", "LookupInvitation", "AcceptInvitation",
}

func TestFrontendIsTheCoreWithoutFeatureMethods(t *testing.T) {
	f, err := frontend.New(frontend.Options{PublishableKey: "pk_live_eu_x"})
	if err != nil {
		t.Fatal(err)
	}
	typ := reflect.TypeOf(f)
	for _, m := range []string{"SignIn", "SignUp", "StartSignUp", "VerifyMfa", "SendSignInCode", "StartPasswordReset", "GetToken", "Refresh", "GetProfile", "SignOut", "Locate", "Request"} {
		if _, ok := typ.MethodByName(m); !ok {
			t.Errorf("FoxLoginFrontend has no %s", m)
		}
	}
	for _, m := range featureMethods {
		if _, ok := typ.MethodByName(m); ok {
			t.Errorf("FoxLoginFrontend has feature method %s", m)
		}
	}
}

func TestAllInOneClientHasEveryFeature(t *testing.T) {
	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x"})
	if err != nil {
		t.Fatal(err)
	}
	typ := reflect.TypeOf(c)
	for _, m := range append(featureMethods, "SignIn", "GetToken", "VerifyMfa", "HandleGoogleRedirect") {
		if _, ok := typ.MethodByName(m); !ok {
			t.Errorf("Client has no %s", m)
		}
	}
	var _ *frontend.FoxLoginFrontend = c.FoxLoginFrontend
}

// pathRecorder is an httptest server that answers by path and records every path it was asked.
type pathRecorder struct {
	mu    sync.Mutex
	paths []string
	srv   *httptest.Server
}

func newPathRecorder(t *testing.T, answers map[string]any) *pathRecorder {
	r := &pathRecorder{}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.paths = append(r.paths, req.URL.Path)
		r.mu.Unlock()
		if body, ok := answers[req.URL.Path]; ok {
			writeJSON(w, 200, body)
			return
		}
		writeJSON(w, 404, map[string]any{"error": map[string]any{"code": "not_found", "message": "nope"}})
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *pathRecorder) asked(path string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.paths {
		if p == path {
			return true
		}
	}
	return false
}

func TestFeatureFunctionsTakeTheCoreClient(t *testing.T) {
	ctx := context.Background()
	rec := newPathRecorder(t, map[string]any{
		"/v1/client/locate":      map[string]any{"region": "EU", "host": "https://eu.auth.foxlogin.app"},
		"/v1/client/sign_in/sms": map[string]any{"status": "code_sent"},
	})
	fox, err := frontend.New(frontend.Options{PublishableKey: "pk_live_eu_x", BaseURL: rec.srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	res, err := sms.SendCode(ctx, fox, sms.SendCodeInput{Phone: "+90 532 123 45 67"})
	if err != nil || res.Status != "code_sent" || !rec.asked("/v1/client/sign_in/sms") {
		t.Fatalf("sms.SendCode = %+v, %v (asked %v)", res, err, rec.paths)
	}
	var fe *frontend.Error
	if _, err := passkeys.List(ctx, fox); !errors.As(err, &fe) || fe.Code != "signed_out" {
		t.Fatalf("passkeys.List signed out: %v", err)
	}
}

func TestRedirectHandlers(t *testing.T) {
	ctx := context.Background()
	session := map[string]any{
		"user": testUser(), "session_id": "ses_1", "access_token": "at1", "refresh_token": "rt1",
		"token_type": "Bearer", "expires_in": 600,
	}
	rec := newPathRecorder(t, map[string]any{"/v1/client/sign_in/magic_link/verify": session})
	opts := frontend.Options{PublishableKey: "pk_live_eu_x", BaseURL: rec.srv.URL}
	fox, err := frontend.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	magic := url.Values{"fox_magic": {"mlt_eu_1"}, "fox_region": {"EU"}}

	// The social handler ignores a magic link; the magic-link handler ignores a social return.
	if r, err := social.HandleRedirect(ctx, fox, magic, ""); r != nil || err != nil {
		t.Fatalf("social.HandleRedirect(magic) = %+v, %v", r, err)
	}
	if r, err := magiclink.HandleRedirect(ctx, fox, url.Values{"fox_code": {"c"}}); r != nil || err != nil {
		t.Fatalf("magiclink.HandleRedirect(social) = %+v, %v", r, err)
	}
	if rec.asked("/v1/client/sign_in/magic_link/verify") || rec.asked("/v1/client/oauth/token") {
		t.Fatalf("a handler called the server for a return it does not handle: %v", rec.paths)
	}

	r, err := magiclink.HandleRedirect(ctx, fox, magic)
	if err != nil || r == nil || r.Status != "signed_in" {
		t.Fatalf("magiclink.HandleRedirect = %+v, %v", r, err)
	}

	// The all-in-one client handles both.
	c, err := foxlogin.NewClient(opts)
	if err != nil {
		t.Fatal(err)
	}
	r, err = c.HandleRedirect(ctx, magic, "")
	if err != nil || r == nil || r.Status != "signed_in" {
		t.Fatalf("Client.HandleRedirect(magic) = %+v, %v", r, err)
	}
	if _, err := c.HandleRedirect(ctx, url.Values{"fox_error": {"access_denied"}}, ""); err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Fatalf("Client.HandleRedirect(social error) = %v", err)
	}
}

func TestFoxLoginServerIsTheAdminClient(t *testing.T) {
	if reflect.TypeOf((*server.FoxLoginServer)(nil)) != reflect.TypeOf((*server.AdminClient)(nil)) ||
		reflect.TypeOf((*foxlogin.AdminClient)(nil)) != reflect.TypeOf((*server.FoxLoginServer)(nil)) {
		t.Fatal("FoxLoginServer and AdminClient are different types")
	}
	srv, err := server.New(server.Options{SecretKey: "sk_live_eu_x", BaseURL: "http://localhost:1"})
	if err != nil {
		t.Fatal(err)
	}
	var admin *foxlogin.AdminClient = srv
	if admin.Users == (server.UsersService{}) {
		t.Fatal("services not set")
	}
	if _, err := server.New(server.Options{SecretKey: "pk_live_eu_x"}); err == nil {
		t.Fatal("a publishable key was accepted as a secret key")
	}
}

// TestImportGraph checks that the frontend core does not import a feature package or the
// server, and the server does not import the frontend: a program links only what it imports.
func TestImportGraph(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil || testing.Short() {
		t.Skip("go tool not available")
	}
	deps := func(pkg string) string {
		out, err := exec.Command(gobin, "list", "-deps", pkg).Output()
		if err != nil {
			t.Fatalf("go list -deps %s: %v", pkg, err)
		}
		return string(out)
	}
	const mod = "github.com/METANETSOFT/foxlogin-go"
	fe := deps(mod + "/frontend")
	for _, p := range []string{"/frontend/social", "/frontend/magiclink", "/frontend/passkeys", "/frontend/mfa", "/frontend/sms", "/frontend/hosted", "/frontend/invitations", "/server"} {
		if strings.Contains(fe, mod+p+"\n") {
			t.Errorf("frontend imports %s", p)
		}
	}
	if strings.Contains(fe, "golang-jwt") || strings.Contains(fe, "circl") {
		t.Error("frontend imports the token verification libraries")
	}
	if strings.Contains(deps(mod+"/server"), mod+"/frontend\n") {
		t.Error("server imports the frontend")
	}
	if strings.Contains(deps(mod+"/frontend/sms"), mod+"/frontend/passkeys\n") {
		t.Error("frontend/sms imports frontend/passkeys")
	}
}
