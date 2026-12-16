package foxlogin_test

import (
	"context"
	"testing"

	foxlogin "github.com/METANETSOFT/foxlogin-go"
)

// FOXLOGIN_BASE_URL: the deployment root where the discovery document is read (SDK-SPEC.md).

// envDoc is today's document with region EU on a host of its own, so a call that reaches it
// must have come from the document read at FOXLOGIN_BASE_URL.
func envDoc(t *testing.T, root string) map[string]any {
	d := today(t)
	d["issuer"], d["management_api"] = root, root
	sub(d, "regions")["EU"] = map[string]any{"host": "https://eu-auth-env.foxlogin.app", "jwks_uri": "https://eu-auth-env.foxlogin.app/.well-known/jwks.json", "status": "active"}
	return d
}

func TestBaseURLEnvClientReadsTheDocumentThere(t *testing.T) {
	t.Setenv(foxlogin.BaseURLEnv, " https://api-env.foxlogin.app/ ")
	f := &fakeFox{doc: envDoc(t, "https://api-env.foxlogin.app"), routes: map[string]func(call) reply{
		"GET /v1/client/app": fixed(map[string]any{"id": "app_x"}),
	}}
	c, err := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: f.client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetAppConfig(context.Background()); err != nil {
		t.Fatal(err)
	}
	eq(t, "document reads", hosts(f.docs()), []string{"api-env.foxlogin.app"})
	eq(t, "calls", f.api(), []string{"eu-auth-env.foxlogin.app/v1/client/app"})
}

func TestBaseURLEnvExplicitDiscoveryURLWins(t *testing.T) {
	t.Setenv(foxlogin.BaseURLEnv, "https://api-env.foxlogin.app")
	f := &fakeFox{doc: envDoc(t, "https://api-other.foxlogin.app"), routes: map[string]func(call) reply{
		"GET /v1/client/app": fixed(map[string]any{"id": "app_x"}),
	}}
	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", DiscoveryURL: "https://api-other.foxlogin.app", HTTPClient: f.client()})
	if _, err := c.GetAppConfig(context.Background()); err != nil {
		t.Fatal(err)
	}
	eq(t, "document reads", hosts(f.docs()), []string{"api-other.foxlogin.app"})
}

func TestBaseURLEnvExplicitBaseURLWins(t *testing.T) {
	t.Setenv(foxlogin.BaseURLEnv, "https://api-env.foxlogin.app")
	f := &fakeFox{doc: today(t), routes: map[string]func(call) reply{
		"GET /v1/applications": fixed(map[string]any{"data": []any{}}),
	}}
	admin, _ := foxlogin.NewAdminClient(foxlogin.AdminOptions{SecretKey: "sk_live_eu_x", BaseURL: "https://mgmt-pinned.foxlogin.app", HTTPClient: f.client()})
	if _, err := admin.Applications.List(context.Background()); err != nil {
		t.Fatal(err)
	}
	eq(t, "document reads", hosts(f.docs()), []string{"mgmt-pinned.foxlogin.app"})
	eq(t, "calls", f.api(), []string{"mgmt-pinned.foxlogin.app/v1/applications"})
}

func TestBaseURLEnvAdminUsesItAsBase(t *testing.T) {
	t.Setenv(foxlogin.BaseURLEnv, "https://api-env2.foxlogin.app")
	f := &fakeFox{doc: today(t), routes: map[string]func(call) reply{
		"GET /v1/applications": fixed(map[string]any{"data": []any{}}),
	}}
	admin, err := foxlogin.NewAdminClient(foxlogin.AdminOptions{SecretKey: "sk_live_eu_x", HTTPClient: f.client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Applications.List(context.Background()); err != nil {
		t.Fatal(err)
	}
	eq(t, "document reads", hosts(f.docs()), []string{"api-env2.foxlogin.app"})
	eq(t, "calls", f.api(), []string{"api-env2.foxlogin.app/v1/applications"})
}

func TestBaseURLEnvVerifyTokenReadsTheDocumentThere(t *testing.T) {
	t.Setenv(foxlogin.BaseURLEnv, "https://api-env3.foxlogin.app")
	empty := fixed(map[string]any{"keys": []any{}})
	f := &fakeFox{doc: envDoc(t, "https://api-env3.foxlogin.app"), routes: map[string]func(call) reply{
		"GET /.well-known/jwks.json": empty,
	}}
	// A well-formed token with an unknown kid makes VerifyToken read the document.
	_, _ = foxlogin.VerifyToken(context.Background(), "eyJhbGciOiJFZERTQSIsImtpZCI6Im5vYm9keSJ9.eyJzdWIiOiJ1In0.c2ln", foxlogin.VerifyOptions{HTTPClient: f.client()})
	docs := hosts(f.docs())
	if len(docs) == 0 || docs[0] != "api-env3.foxlogin.app" {
		t.Fatalf("document reads = %v, want api-env3.foxlogin.app", docs)
	}
}

func TestBaseURLEnvEmptyIsIgnored(t *testing.T) {
	t.Setenv(foxlogin.BaseURLEnv, "   ")
	f := &fakeFox{doc: today(t), routes: map[string]func(call) reply{
		"GET /v1/client/app": fixed(map[string]any{"id": "app_x"}),
	}}
	c, _ := foxlogin.NewClient(foxlogin.ClientOptions{PublishableKey: "pk_live_eu_x", HTTPClient: f.client()})
	if _, err := c.GetAppConfig(context.Background()); err != nil {
		t.Fatal(err)
	}
	eq(t, "document reads", hosts(f.docs()), []string{"eu.auth.foxlogin.app"})
	if foxlogin.EnvBaseURL() != "" {
		t.Fatalf("EnvBaseURL = %q", foxlogin.EnvBaseURL())
	}
}
