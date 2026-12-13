package core

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DiscoveryPath is where every Fox Login host serves the discovery document: which regions
// exist, their hosts, the key sets, and the method, path and kind of server of every operation
// (SDK contract 0.11). The SDK reads it so that a region or path added later is reached
// without updating the package.
const DiscoveryPath = "/.well-known/foxlogin-configuration"

// DefaultDiscoveryBaseURL is the host the discovery document is read from when nothing else
// is configured (the server side: AdminClient, VerifyToken).
const DefaultDiscoveryBaseURL = "https://api.foxlogin.app"

// BaseURLEnv is the environment variable that names the deployment root where the discovery
// document is served (e.g. https://api-staging.foxlogin.app). Explicit BaseURL / DiscoveryURL
// options win over it; it wins over the built-in hosts.
const BaseURLEnv = "FOXLOGIN_BASE_URL"

// EnvBaseURL returns FOXLOGIN_BASE_URL, trimmed and without trailing slashes; "" when it is
// unset or empty.
func EnvBaseURL() string {
	return strings.TrimRight(strings.TrimSpace(os.Getenv(BaseURLEnv)), "/")
}

const (
	defaultDiscoveryMaxAge = 300 * time.Second
	// discoveryRetryAfterFailure is how long a failed read is not repeated (not in the spec:
	// a recovered discovery is seen at most this late).
	discoveryRetryAfterFailure = 60 * time.Second
	discoveryFetchTimeout      = 5 * time.Second
)

// DiscoveryOperation is one operation of the discovery document. Path is the full path with
// {name} placeholders. Server is "region" (a region host), "management" (the Management API),
// "hosted" (a page on a region host the browser opens) or "callback".
type DiscoveryOperation struct {
	Method string   `json:"method"`
	Path   string   `json:"path"`
	Server string   `json:"server"`
	Also   []string `json:"also,omitempty"`
}

// DiscoveryRegion is one region of the discovery document.
type DiscoveryRegion struct {
	Host    string `json:"host"`
	JWKSURI string `json:"jwks_uri,omitempty"`
	Status  string `json:"status,omitempty"`
}

// DiscoveryDocument is the document served at DiscoveryPath (version 1).
type DiscoveryDocument struct {
	Version       int                           `json:"version"`
	Issuer        string                        `json:"issuer"`
	ManagementAPI string                        `json:"management_api"`
	Callback      string                        `json:"callback,omitempty"`
	DefaultRegion string                        `json:"default_region,omitempty"`
	Regions       map[string]DiscoveryRegion    `json:"regions"`
	JWKSURIs      []string                      `json:"jwks_uris"`
	Operations    map[string]DiscoveryOperation `json:"operations"`
}

// builtinOperations are the operations this package wraps, with today's paths: used when the
// document cannot be read and for an operation the document does not list.
var builtinOperations = map[string]DiscoveryOperation{
	"applications.create":                        {Method: "POST", Path: "/v1/applications", Server: "management"},
	"applications.get":                           {Method: "GET", Path: "/v1/applications/{app_id}", Server: "management"},
	"applications.list":                          {Method: "GET", Path: "/v1/applications", Server: "management"},
	"applications.providers.get":                 {Method: "GET", Path: "/v1/applications/{app_id}/providers/{provider}", Server: "management"},
	"applications.providers.list":                {Method: "GET", Path: "/v1/applications/{app_id}/providers", Server: "management"},
	"applications.tokens.verify":                 {Method: "POST", Path: "/v1/applications/{app_id}/tokens/verify", Server: "management"},
	"applications.update":                        {Method: "PATCH", Path: "/v1/applications/{app_id}", Server: "management"},
	"applications.providers.set":                 {Method: "PUT", Path: "/v1/applications/{app_id}/providers/{provider}", Server: "management"},
	"client.app":                                 {Method: "GET", Path: "/v1/client/app", Server: "region"},
	"client.check":                               {Method: "POST", Path: "/v1/client/check", Server: "region"},
	"client.hosted.authorize":                    {Method: "POST", Path: "/v1/client/hosted/authorize", Server: "region"},
	"client.hosted.token":                        {Method: "POST", Path: "/v1/client/hosted/token", Server: "region"},
	"client.invitations.accept":                  {Method: "POST", Path: "/v1/client/invitations/accept", Server: "region"},
	"client.invitations.lookup":                  {Method: "POST", Path: "/v1/client/invitations/lookup", Server: "region"},
	"client.identifiers.changes.cancel":          {Method: "DELETE", Path: "/v1/client/identifiers/changes/{change_id}", Server: "region"},
	"client.identifiers.changes.confirm":         {Method: "POST", Path: "/v1/client/identifiers/changes/{change_id}/confirm", Server: "region"},
	"client.identifiers.changes.create":          {Method: "POST", Path: "/v1/client/identifiers/changes", Server: "region"},
	"client.identifiers.changes.factor":          {Method: "POST", Path: "/v1/client/identifiers/changes/{change_id}/factor", Server: "region"},
	"client.identifiers.changes.old_code":        {Method: "POST", Path: "/v1/client/identifiers/changes/{change_id}/old_code", Server: "region"},
	"client.identifiers.changes.passkey_options": {Method: "POST", Path: "/v1/client/identifiers/changes/{change_id}/passkey/options", Server: "region"},
	"client.identifiers.changes.resend":          {Method: "POST", Path: "/v1/client/identifiers/changes/{change_id}/resend", Server: "region"},
	"client.identifiers.dispute":                 {Method: "POST", Path: "/v1/client/identifiers/dispute", Server: "region"},
	"client.identifiers.disputes.restore":        {Method: "POST", Path: "/v1/client/identifiers/disputes/{dispute_id}/restore", Server: "region"},
	"client.identifiers.list":                    {Method: "GET", Path: "/v1/client/identifiers", Server: "region"},
	"client.identifiers.primary":                 {Method: "POST", Path: "/v1/client/identifiers/{identifier_id}/primary", Server: "region"},
	"client.ip":                                  {Method: "GET", Path: "/v1/client/ip", Server: "region"},
	"client.locate":                              {Method: "POST", Path: "/v1/client/locate", Server: "region"},
	"client.mfa.sms.enable":                      {Method: "POST", Path: "/v1/client/mfa/sms/enable", Server: "region"},
	"client.mfa.sms.remove":                      {Method: "POST", Path: "/v1/client/mfa/sms/remove", Server: "region"},
	"client.mfa.sms.send":                        {Method: "POST", Path: "/v1/client/mfa/sms/send", Server: "region"},
	"client.mfa.sms.setup":                       {Method: "POST", Path: "/v1/client/mfa/sms/setup", Server: "region"},
	"client.mfa.totp.disable":                    {Method: "POST", Path: "/v1/client/mfa/totp/disable", Server: "region"},
	"client.mfa.totp.enable":                     {Method: "POST", Path: "/v1/client/mfa/totp/enable", Server: "region"},
	"client.mfa.totp.setup":                      {Method: "POST", Path: "/v1/client/mfa/totp/setup", Server: "region"},
	"client.oauth.complete":                      {Method: "POST", Path: "/v1/client/oauth/complete", Server: "region"},
	"client.oauth.link":                          {Method: "POST", Path: "/v1/client/oauth/link", Server: "region"},
	"client.oauth.link.start":                    {Method: "POST", Path: "/v1/client/oauth/link/start", Server: "region"},
	"client.oauth.token":                         {Method: "POST", Path: "/v1/client/oauth/token", Server: "region"},
	"client.passkeys.delete":                     {Method: "DELETE", Path: "/v1/client/passkeys/{passkey_id}", Server: "region"},
	"client.passkeys.list":                       {Method: "GET", Path: "/v1/client/passkeys", Server: "region"},
	"client.passkeys.register.finish":            {Method: "POST", Path: "/v1/client/passkeys/register/finish", Server: "region"},
	"client.passkeys.register.start":             {Method: "POST", Path: "/v1/client/passkeys/register/start", Server: "region"},
	"client.passkeys.update":                     {Method: "PATCH", Path: "/v1/client/passkeys/{passkey_id}", Server: "region"},
	"client.password.change":                     {Method: "POST", Path: "/v1/client/password", Server: "region"},
	"client.password_reset":                      {Method: "POST", Path: "/v1/client/password_reset", Server: "region"},
	"client.password_reset.confirm":              {Method: "POST", Path: "/v1/client/password_reset/confirm", Server: "region"},
	"client.password_reset.link.check":           {Method: "POST", Path: "/v1/client/password_reset/link/check", Server: "region"},
	"client.password_reset.link.confirm":         {Method: "POST", Path: "/v1/client/password_reset/link/confirm", Server: "region"},
	"client.profile.get":                         {Method: "GET", Path: "/v1/client/profile", Server: "region"},
	"client.profile.update":                      {Method: "PATCH", Path: "/v1/client/profile", Server: "region"},
	"client.requirements.complete":               {Method: "POST", Path: "/v1/client/requirements/complete", Server: "region"},
	"client.sessions.list":                       {Method: "GET", Path: "/v1/client/sessions", Server: "region"},
	"client.sessions.revoke":                     {Method: "DELETE", Path: "/v1/client/sessions/{session_id}", Server: "region"},
	"client.sessions.revoke_others":              {Method: "POST", Path: "/v1/client/sessions/revoke_others", Server: "region"},
	"client.sign_in":                             {Method: "POST", Path: "/v1/client/sign_in", Server: "region"},
	"client.sign_in.code":                        {Method: "POST", Path: "/v1/client/sign_in/code", Server: "region"},
	"client.sign_in.code.verify":                 {Method: "POST", Path: "/v1/client/sign_in/code/verify", Server: "region"},
	"client.sign_in.email_code":                  {Method: "POST", Path: "/v1/client/sign_in/email_code", Server: "region"},
	"client.sign_in.email_code.verify":           {Method: "POST", Path: "/v1/client/sign_in/email_code/verify", Server: "region"},
	"client.sign_in.magic_link":                  {Method: "POST", Path: "/v1/client/sign_in/magic_link", Server: "region"},
	"client.sign_in.magic_link.code":             {Method: "POST", Path: "/v1/client/sign_in/magic_link/code", Server: "region"},
	"client.sign_in.magic_link.verify":           {Method: "POST", Path: "/v1/client/sign_in/magic_link/verify", Server: "region"},
	"client.sign_in.mfa":                         {Method: "POST", Path: "/v1/client/sign_in/mfa", Server: "region"},
	"client.sign_in.mfa.passkey":                 {Method: "POST", Path: "/v1/client/sign_in/mfa/passkey", Server: "region"},
	"client.sign_in.mfa.passkey.verify":          {Method: "POST", Path: "/v1/client/sign_in/mfa/passkey/verify", Server: "region"},
	"client.sign_in.mfa.sms":                     {Method: "POST", Path: "/v1/client/sign_in/mfa/sms", Server: "region"},
	"client.sign_in.passkey":                     {Method: "POST", Path: "/v1/client/sign_in/passkey", Server: "region"},
	"client.sign_in.passkey.verify":              {Method: "POST", Path: "/v1/client/sign_in/passkey/verify", Server: "region"},
	"client.sign_in.sms":                         {Method: "POST", Path: "/v1/client/sign_in/sms", Server: "region"},
	"client.sign_in.sms.verify":                  {Method: "POST", Path: "/v1/client/sign_in/sms/verify", Server: "region"},
	"client.sign_out":                            {Method: "POST", Path: "/v1/client/sign_out", Server: "region"},
	"client.sign_up":                             {Method: "POST", Path: "/v1/client/sign_up", Server: "region"},
	"client.sign_up.code":                        {Method: "POST", Path: "/v1/client/sign_up/code", Server: "region"},
	"client.sign_up.complete":                    {Method: "POST", Path: "/v1/client/sign_up/complete", Server: "region"},
	"client.sign_up.guest":                       {Method: "POST", Path: "/v1/client/sign_up/guest", Server: "region"},
	"client.sign_up.start":                       {Method: "POST", Path: "/v1/client/sign_up/start", Server: "region"},
	"client.sign_up.verify":                      {Method: "POST", Path: "/v1/client/sign_up/verify", Server: "region"},
	"client.step_up":                             {Method: "POST", Path: "/v1/client/step_up", Server: "region"},
	"client.token.refresh":                       {Method: "POST", Path: "/v1/client/token", Server: "region"},
	"discovery.get":                              {Method: "GET", Path: "/.well-known/foxlogin-configuration", Server: "management"},
	"hosted.reset_password":                      {Method: "GET", Path: "/hosted/reset-password", Server: "hosted"},
	"hosted.sign_in":                             {Method: "GET", Path: "/hosted/sign-in", Server: "hosted"},
	"hosted.sign_out":                            {Method: "GET", Path: "/hosted/sign-out", Server: "hosted"},
	"hosted.sign_up":                             {Method: "GET", Path: "/hosted/sign-up", Server: "hosted"},
	"invitations.create":                         {Method: "POST", Path: "/v1/applications/{app_id}/invitations", Server: "management"},
	"invitations.create_bulk":                    {Method: "POST", Path: "/v1/applications/{app_id}/invitations/bulk", Server: "management"},
	"invitations.get":                            {Method: "GET", Path: "/v1/applications/{app_id}/invitations/{invitation_id}", Server: "management"},
	"invitations.list":                           {Method: "GET", Path: "/v1/applications/{app_id}/invitations", Server: "management"},
	"invitations.resend":                         {Method: "POST", Path: "/v1/applications/{app_id}/invitations/{invitation_id}/resend", Server: "management"},
	"invitations.revoke":                         {Method: "POST", Path: "/v1/applications/{app_id}/invitations/{invitation_id}/revoke", Server: "management"},
	"keys.jwks":                                  {Method: "GET", Path: "/.well-known/jwks.json", Server: "management"},
	"links.verify":                               {Method: "POST", Path: "/v1/links/verify", Server: "management"},
	"oauth.google.start":                         {Method: "GET", Path: "/v1/oauth/google/start", Server: "hosted"},
	"oauth.start":                                {Method: "GET", Path: "/v1/oauth/{provider}/start", Server: "hosted"},
	"organization.claim_link":                    {Method: "POST", Path: "/v1/claim-link", Server: "management"},
	"users.batch":                                {Method: "POST", Path: "/v1/applications/{app_id}/users/batch", Server: "management"},
	"users.create":                               {Method: "POST", Path: "/v1/applications/{app_id}/users", Server: "management"},
	"users.get":                                  {Method: "GET", Path: "/v1/applications/{app_id}/users/{user_id}", Server: "management"},
	"users.identifiers.add":                      {Method: "POST", Path: "/v1/applications/{app_id}/users/{user_id}/identifiers", Server: "management"},
	"users.identifiers.delete":                   {Method: "DELETE", Path: "/v1/applications/{app_id}/users/{user_id}/identifiers/{identifier_id}", Server: "management"},
	"users.identifiers.list":                     {Method: "GET", Path: "/v1/applications/{app_id}/users/{user_id}/identifiers", Server: "management"},
	"users.identifiers.update":                   {Method: "PATCH", Path: "/v1/applications/{app_id}/users/{user_id}/identifiers/{identifier_id}", Server: "management"},
	"users.labels.set":                           {Method: "PUT", Path: "/v1/applications/{app_id}/users/{user_id}/labels", Server: "management"},
	"users.list":                                 {Method: "GET", Path: "/v1/applications/{app_id}/users", Server: "management"},
	"users.passkeys.delete":                      {Method: "DELETE", Path: "/v1/applications/{app_id}/users/{user_id}/passkeys/{passkey_id}", Server: "management"},
	"users.passkeys.list":                        {Method: "GET", Path: "/v1/applications/{app_id}/users/{user_id}/passkeys", Server: "management"},
	"users.unfreeze":                             {Method: "POST", Path: "/v1/applications/{app_id}/users/{user_id}/unfreeze", Server: "management"},
}

func BuiltinRegionHost(region string) string {
	return "https://" + strings.ToLower(region) + ".auth.foxlogin.app"
}

// builtinDiscovery is today's hosts and paths. Regions are not listed: any region is
// https://<code>.auth.foxlogin.app.
func builtinDiscovery() DiscoveryDocument {
	ops := make(map[string]DiscoveryOperation, len(builtinOperations))
	for k, v := range builtinOperations {
		ops[k] = v
	}
	return DiscoveryDocument{
		Version:       1,
		Issuer:        Issuer,
		ManagementAPI: DefaultDiscoveryBaseURL,
		Callback:      "https://callback.foxlogin.app",
		DefaultRegion: "EU",
		Regions:       map[string]DiscoveryRegion{},
		JWKSURIs:      []string{DefaultJWKSURL},
		Operations:    ops,
	}
}

// HostPolicy is the host check: https on foxlogin.app or a name under it; or a host the
// developer trusted (AllowedHosts, the host of a custom BaseURL / DiscoveryURL), which may use
// http only on localhost, 127.0.0.1 and ::1.
type HostPolicy struct {
	hostnames []string
	origins   []string
}

func NewHostPolicy(explicit []string, allowed []string) HostPolicy {
	var p HostPolicy
	for _, e := range explicit {
		if e == "" {
			continue
		}
		if u, err := url.Parse(e); err == nil && u.Hostname() != "" {
			p.hostnames = append(p.hostnames, strings.ToLower(u.Hostname()))
		}
	}
	for _, a := range allowed {
		v := strings.ToLower(strings.TrimSpace(a))
		if v == "" {
			continue
		}
		if strings.Contains(v, "://") {
			if o := originOf(v); o != "" {
				p.origins = append(p.origins, o)
			}
		} else {
			p.hostnames = append(p.hostnames, strings.Trim(v, "[]"))
		}
	}
	return p
}

func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		return u.Scheme + "://" + host + ":" + port
	}
	return u.Scheme + "://" + host
}

func (p HostPolicy) allows(raw string) bool {
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return false
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	if u.Scheme == "https" && (host == "foxlogin.app" || strings.HasSuffix(host, ".foxlogin.app")) {
		return true
	}
	trusted := false
	for _, h := range p.hostnames {
		if h == host {
			trusted = true
		}
	}
	o := originOf(raw)
	for _, h := range p.origins {
		if h == o {
			trusted = true
		}
	}
	if !trusted {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	return u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1")
}

// checkDiscovery returns the document, normalized, when this SDK can use it: version 1, every
// host passing the host check, the fields it needs present. A malformed operation entry is
// skipped (the built-in one, if any, is used for it).
func checkDiscovery(raw []byte, policy HostPolicy) (*DiscoveryDocument, bool) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, false
	}
	if v, ok := m["version"].(float64); !ok || v != 1 {
		return nil, false
	}
	mgmt, _ := m["management_api"].(string)
	if !policy.allows(mgmt) {
		return nil, false
	}
	regionsRaw, ok := m["regions"].(map[string]any)
	if !ok {
		return nil, false
	}
	doc := &DiscoveryDocument{
		Version:       1,
		Issuer:        Issuer,
		ManagementAPI: strings.TrimRight(mgmt, "/"),
		Regions:       map[string]DiscoveryRegion{},
		JWKSURIs:      []string{},
		Operations:    map[string]DiscoveryOperation{},
	}
	for code, v := range regionsRaw {
		reg, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		host, _ := reg["host"].(string)
		if !policy.allows(host) {
			return nil, false
		}
		r := DiscoveryRegion{Host: strings.TrimRight(host, "/")}
		if j, present := reg["jwks_uri"]; present {
			js, _ := j.(string)
			if !policy.allows(js) {
				return nil, false
			}
			r.JWKSURI = js
		}
		r.Status, _ = reg["status"].(string)
		doc.Regions[strings.ToUpper(code)] = r
	}
	if j, present := m["jwks_uris"]; present {
		list, ok := j.([]any)
		if !ok {
			return nil, false
		}
		for _, e := range list {
			s, _ := e.(string)
			if !policy.allows(s) {
				return nil, false
			}
			doc.JWKSURIs = append(doc.JWKSURIs, s)
		}
	}
	opsRaw, ok := m["operations"].(map[string]any)
	if !ok {
		return nil, false
	}
	for name, v := range opsRaw {
		op, ok := v.(map[string]any)
		if !ok {
			continue
		}
		method, _ := op["method"].(string)
		path, _ := op["path"].(string)
		server, _ := op["server"].(string)
		if method == "" || !strings.HasPrefix(path, "/") || server == "" {
			continue
		}
		entry := DiscoveryOperation{Method: strings.ToUpper(method), Path: path, Server: server}
		if also, ok := op["also"].([]any); ok {
			for _, a := range also {
				if s, ok := a.(string); ok {
					entry.Also = append(entry.Also, s)
				}
			}
		}
		doc.Operations[name] = entry
	}
	if s, ok := m["issuer"].(string); ok && s != "" {
		doc.Issuer = s
	}
	doc.Callback, _ = m["callback"].(string)
	if s, ok := m["default_region"].(string); ok {
		doc.DefaultRegion = strings.ToUpper(s)
	}
	return doc, true
}

var maxAgeRe = regexp.MustCompile(`(?i)(?:^|,)\s*max-age\s*=\s*"?(\d+)"?`)

func maxAgeOf(cacheControl string) time.Duration {
	if m := maxAgeRe.FindStringSubmatch(cacheControl); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil {
			return time.Duration(n) * time.Second
		}
	}
	return defaultDiscoveryMaxAge
}

func discoveryURLOf(base string) string {
	b := strings.TrimRight(base, "/")
	if strings.HasSuffix(b, DiscoveryPath) {
		return b
	}
	return b + DiscoveryPath
}

// OperationOf returns an operation: from the document, else the built-in table, else an
// *Error with code "unknown_operation".
func OperationOf(doc DiscoveryDocument, name string) (DiscoveryOperation, error) {
	if op, ok := doc.Operations[name]; ok {
		return op, nil
	}
	if op, ok := builtinOperations[name]; ok {
		return op, nil
	}
	return DiscoveryOperation{}, &Error{Status: 0, Code: "unknown_operation", Message: fmt.Sprintf("The discovery document has no operation %q.", name)}
}

var placeholderRe = regexp.MustCompile(`\{([^}]+)\}`)

// FillPath fills the {name} placeholders of an operation's path from params (URL-encoded) and
// appends the query.
func FillPath(op DiscoveryOperation, params map[string]string, query url.Values) (string, error) {
	var missing string
	path := placeholderRe.ReplaceAllStringFunc(op.Path, func(m string) string {
		name := m[1 : len(m)-1]
		v := params[name]
		if v == "" && missing == "" {
			missing = name
		}
		return url.PathEscape(v)
	})
	if missing != "" {
		return "", &Error{Status: 0, Code: "missing_parameter", Message: fmt.Sprintf("The operation needs the path parameter %q.", missing), Details: map[string]any{"field": missing}}
	}
	if len(query) > 0 {
		if q := query.Encode(); q != "" {
			path += "?" + q
		}
	}
	return path, nil
}

type reverseEntry struct {
	method string
	re     *regexp.Regexp
	name   string
	vars   int
}

// reverseOperations maps the paths the typed methods build (built-in method + path template)
// back to their operation, most specific first.
var reverseOperations = func() []reverseEntry {
	names := make([]string, 0, len(builtinOperations))
	for n := range builtinOperations {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]reverseEntry, 0, len(names))
	for _, n := range names {
		op := builtinOperations[n]
		parts := placeholderRe.Split(op.Path, -1)
		vars := placeholderRe.FindAllStringSubmatch(op.Path, -1)
		var b strings.Builder
		b.WriteString("^")
		for i, p := range parts {
			b.WriteString(regexp.QuoteMeta(p))
			if i < len(vars) {
				b.WriteString("(?P<" + vars[i][1] + ">[^/]+)")
			}
		}
		b.WriteString("$")
		out = append(out, reverseEntry{method: op.Method, re: regexp.MustCompile(b.String()), name: n, vars: len(vars)})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].vars < out[j].vars })
	return out
}()

// Resolve returns where a typed method's call goes: the built-in operation its method and path
// are, looked up in the document (method, path re-filled with the same, already encoded,
// values, query kept). A path that is no built-in operation is sent as it is.
func Resolve(doc DiscoveryDocument, method, path string) (string, string) {
	bare, query, hasQuery := strings.Cut(path, "?")
	for _, e := range reverseOperations {
		if e.method != strings.ToUpper(method) {
			continue
		}
		m := e.re.FindStringSubmatch(bare)
		if m == nil {
			continue
		}
		op, err := OperationOf(doc, e.name)
		if err != nil {
			return method, path
		}
		values := map[string]string{}
		for i, n := range e.re.SubexpNames() {
			if n != "" {
				values[n] = m[i]
			}
		}
		ok := true
		filled := placeholderRe.ReplaceAllStringFunc(op.Path, func(s string) string {
			v, found := values[s[1:len(s)-1]]
			if !found {
				ok = false
			}
			return v
		})
		if !ok {
			// The document's path needs a value the built-in one does not carry.
			return method, path
		}
		if hasQuery {
			filled += "?" + query
		}
		return op.Method, filled
	}
	return method, path
}

// Relocate returns a URL a builder made with a built-in path, with the document's path (pages
// the browser opens: GET).
func Relocate(doc DiscoveryDocument, raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	_, path := Resolve(doc, http.MethodGet, u.EscapedPath())
	out := u.Scheme + "://" + u.Host + path
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out
}

type discoveryCopy struct {
	Doc       DiscoveryDocument `json:"doc"`
	ETag      string            `json:"etag,omitempty"`
	FetchedAt time.Time         `json:"fetched_at"`
	MaxAge    time.Duration     `json:"max_age"`
}

// Discovery reads the document on first use and keeps it: in memory, and in the client's
// session storage when one is given. Fresh for max-age; after that calls use the copy while it
// is revalidated in the background with If-None-Match (304 keeps it). It never fails a call.
type Discovery struct {
	url      string
	policy   HostPolicy
	store    SessionStorage
	storeKey string
	now      func() time.Time

	refreshMu sync.Mutex // one read at a time

	mu       sync.Mutex
	copy     *discoveryCopy
	failedAt time.Time
	restored bool
	bg       bool
	bgWG     sync.WaitGroup
}

func NewDiscovery(base string, policy HostPolicy, store SessionStorage) *Discovery {
	u := discoveryURLOf(base)
	return &Discovery{url: u, policy: policy, store: store, storeKey: "foxlogin:discovery:" + u, now: time.Now}
}

// Current returns the document without waiting: the last good copy, else the built-ins.
func (d *Discovery) Current() DiscoveryDocument {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.copy != nil {
		return d.copy.Doc
	}
	return builtinDiscovery()
}

func (d *Discovery) mayRetryLocked() bool {
	return d.failedAt.IsZero() || d.now().Sub(d.failedAt) >= discoveryRetryAfterFailure
}

func (d *Discovery) restore(ctx context.Context) {
	d.mu.Lock()
	if d.restored || d.store == nil {
		d.restored = true
		d.mu.Unlock()
		return
	}
	d.restored = true
	d.mu.Unlock()
	raw, ok, err := d.store.Get(ctx, d.storeKey)
	if err != nil || !ok || raw == "" {
		return
	}
	var kept struct {
		Doc       json.RawMessage `json:"doc"`
		ETag      string          `json:"etag"`
		FetchedAt time.Time       `json:"fetched_at"`
		MaxAge    time.Duration   `json:"max_age"`
	}
	if json.Unmarshal([]byte(raw), &kept) != nil {
		return
	}
	doc, ok := checkDiscovery(kept.Doc, d.policy)
	if !ok {
		return
	}
	d.mu.Lock()
	if d.copy == nil {
		d.copy = &discoveryCopy{Doc: *doc, ETag: kept.ETag, FetchedAt: kept.FetchedAt, MaxAge: kept.MaxAge}
	}
	d.mu.Unlock()
}

// Get returns the document to use now, reading it first when there is no copy.
func (d *Discovery) Get(ctx context.Context, client *http.Client) DiscoveryDocument {
	d.restore(ctx)
	d.mu.Lock()
	switch {
	case d.copy == nil:
		retry := d.mayRetryLocked()
		d.mu.Unlock()
		if retry {
			d.refresh(ctx, client)
		}
	case d.now().Sub(d.copy.FetchedAt) >= d.copy.MaxAge && d.mayRetryLocked() && !d.bg:
		d.bg = true
		d.bgWG.Add(1)
		d.mu.Unlock()
		go func() {
			defer d.bgWG.Done()
			d.refresh(context.Background(), client)
			d.mu.Lock()
			d.bg = false
			d.mu.Unlock()
		}()
	default:
		d.mu.Unlock()
	}
	return d.Current()
}

// RefreshIfOlder reads the document again unless the copy is younger than d (an unknown key id
// must not make every bad token read the document).
func (d *Discovery) RefreshIfOlder(ctx context.Context, client *http.Client, age time.Duration) {
	d.mu.Lock()
	due := (d.copy == nil || d.now().Sub(d.copy.FetchedAt) >= age) && d.mayRetryLocked()
	d.mu.Unlock()
	if due {
		d.refresh(ctx, client)
	}
}

// Wait waits for a background revalidation (tests).
func (d *Discovery) Wait() { d.bgWG.Wait() }

// refresh reads (or revalidates) the document now. It never fails.
func (d *Discovery) refresh(ctx context.Context, client *http.Client) {
	d.refreshMu.Lock()
	defer d.refreshMu.Unlock()
	if client == nil {
		client = http.DefaultClient
	}
	ctx, cancel := context.WithTimeout(ctx, discoveryFetchTimeout)
	defer cancel()
	d.mu.Lock()
	etag := ""
	if d.copy != nil {
		etag = d.copy.ETag
	}
	d.mu.Unlock()

	fail := func() {
		d.mu.Lock()
		d.failedAt = d.now()
		d.mu.Unlock()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.url, nil)
	if err != nil {
		fail()
		return
	}
	req.Header.Set("Accept", "application/json")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	res, err := client.Do(req)
	if err != nil {
		fail()
		return
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		fail()
		return
	}
	maxAge := maxAgeOf(res.Header.Get("Cache-Control"))
	d.mu.Lock()
	switch {
	case res.StatusCode == http.StatusNotModified && d.copy != nil:
		next := *d.copy
		next.FetchedAt, next.MaxAge = d.now(), maxAge
		d.copy = &next
	case res.StatusCode == http.StatusOK:
		doc, ok := checkDiscovery(body, d.policy)
		if !ok {
			d.failedAt = d.now()
			d.mu.Unlock()
			return
		}
		d.copy = &discoveryCopy{Doc: *doc, ETag: res.Header.Get("ETag"), FetchedAt: d.now(), MaxAge: maxAge}
	default:
		d.failedAt = d.now()
		d.mu.Unlock()
		return
	}
	d.failedAt = time.Time{}
	kept := *d.copy
	d.mu.Unlock()
	if d.store != nil {
		if raw, err := json.Marshal(kept); err == nil {
			_ = d.store.Set(ctx, d.storeKey, string(raw))
		}
	}
}

var sharedDiscoveries sync.Map // key -> *Discovery

// SharedDiscovery returns one discovery client per HTTP client, address and options for the
// server side (memory only): every VerifyToken with the same options shares the copy.
func SharedDiscovery(client *http.Client, discoveryURL string, allowed []string) *Discovery {
	target := discoveryURL
	// Explicit option wins; then FOXLOGIN_BASE_URL; then the built-in host.
	env := ""
	if target == "" {
		env = EnvBaseURL()
		target = env
	}
	if target == "" {
		target = DefaultDiscoveryBaseURL
	}
	key := fmt.Sprintf("%p|%s|%s", client, target, strings.Join(allowed, ","))
	if d, ok := sharedDiscoveries.Load(key); ok {
		return d.(*Discovery)
	}
	d := NewDiscovery(target, NewHostPolicy([]string{discoveryURL, env}, allowed), nil)
	actual, _ := sharedDiscoveries.LoadOrStore(key, d)
	return actual.(*Discovery)
}

// RequestOptions are the values of an operation sent with Client.Request or
// AdminClient.Request.
type RequestOptions struct {
	// Params fills the {name} placeholders of the operation's path (URL-encoded).
	Params map[string]string
	// Query is appended to the path.
	Query url.Values
	// Body is sent as JSON.
	Body any
	// Region sends a Client call to that region's host instead of the signed-in account's
	// (ignored by AdminClient).
	Region string
}

// SetClock replaces the clock of the document cache (tests of max-age and revalidation).
func (d *Discovery) SetClock(now func() time.Time) { d.now = now }

// Age makes the kept copy look read d earlier (tests).
func (d *Discovery) Age(by time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.copy != nil {
		next := *d.copy
		next.FetchedAt = next.FetchedAt.Add(-by)
		d.copy = &next
	}
}
