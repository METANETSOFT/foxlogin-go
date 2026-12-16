package foxlogin_test

import (
	"context"
	"net/http"
	"testing"

	foxlogin "github.com/METANETSOFT/foxlogin-go"
)

func TestAdminUpdateApplicationSendsEverySetField(t *testing.T) {
	admin, calls := newAdmin011(t, func(w http.ResponseWriter, c adminCall) {
		writeJSON(w, 200, map[string]any{"id": "app_1"})
	})
	ctx := context.Background()
	yes, no := true, false
	ten, five, zero, empty := 10, 5, 0, ""
	desc := "Shop"
	_, err := admin.Applications.Update(ctx, "app_1", foxlogin.UpdateApplicationInput{
		Description:          &desc,
		Identifiers:          &foxlogin.UpdateApplicationIdentifiers{MultiEmail: &yes, DefaultCallingCode: &empty},
		SignIn:               &foxlogin.UpdateApplicationSignIn{MagicLink: &yes, EmailDelivery: "api"},
		Password:             &foxlogin.UpdateApplicationPassword{MinLength: &ten, RequireSymbol: &yes, LeakedCheck: &no},
		Lockout:              &foxlogin.UpdateApplicationLockout{Enabled: &yes, MaxAttempts: &five},
		Session:              &foxlogin.UpdateApplicationSession{IdleTimeoutMinutes: &zero},
		BlockDisposableEmail: &yes,
		PasswordReset:        &foxlogin.UpdateApplicationPasswordReset{Method: "link"},
		SignUp:               &foxlogin.UpdateApplicationSignUp{Mode: "invitation_only"},
		MFA:                  &foxlogin.UpdateApplicationMFA{Policy: "required", Email: &yes},
		RedirectURLs:         []string{"https://a.example/cb"},
		AllowedOrigins:       []string{},
		Hosted:               map[string]any{"theme": "dark"},
		Passkeys:             map[string]any{"enabled": false},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"allowed_origins":[],"block_disposable_email":true,"description":"Shop",` +
		`"hosted":{"theme":"dark"},"identifiers":{"default_calling_code":null,"multi_email":true},` +
		`"lockout":{"enabled":true,"max_attempts":5},"mfa":{"email":true,"policy":"required"},` +
		`"passkeys":{"enabled":false},"password":{"leaked_check":false,"min_length":10,"require_symbol":true},` +
		`"password_reset":{"method":"link"},"redirect_urls":["https://a.example/cb"],` +
		`"session":{"idle_timeout_minutes":null},"sign_in":{"email_delivery":"api","magic_link":true},` +
		`"sign_up":{"mode":"invitation_only"}}`
	if got := (*calls)[0].raw; got != want {
		t.Fatalf("body =\n%s\nwant\n%s", got, want)
	}

	if _, err := admin.Applications.Update(ctx, "app_1", foxlogin.UpdateApplicationInput{}); err != nil {
		t.Fatal(err)
	}
	if got := (*calls)[1].raw; got != `{}` {
		t.Fatalf("empty update sent %s", got)
	}
}
