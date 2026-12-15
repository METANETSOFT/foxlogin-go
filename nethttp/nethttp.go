// Package nethttp is the net/http middleware of the Fox Login server SDK: it verifies the Fox
// Login access token of a request, puts the verified claims in the request context and answers
// 401 or 403 with the JSON error body of Fox Login's own errors. Standard library only.
//
//	auth := nethttp.Options{VerifyOptions: server.VerifyOptions{ApplicationID: "app_…"}}
//	mux.Handle("/api/me", nethttp.RequireAuth(auth)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
//		claims := nethttp.User(r.Context())
//		fmt.Fprintln(w, claims.Subject)
//	})))
//	mux.Handle("/api/admin", nethttp.RequireAuth(auth)(nethttp.RequireLabel("role", "admin")(adminHandler)))
//
// The token is read from "Authorization: Bearer …", else from the "foxlogin_token" cookie.
//
// The framework adapters github.com/METANETSOFT/foxlogin-go/gin and
// github.com/METANETSOFT/foxlogin-go/echo are separate Go modules built on this package, so an
// application that does not import them never downloads or compiles Gin or Echo.
package nethttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"

	"github.com/METANETSOFT/foxlogin-go/server"
)

// DefaultCookie is the cookie the access token is read from when the request has no
// "Authorization: Bearer" header.
const DefaultCookie = "foxlogin_token"

// Options configures the middlewares: how the token is verified and where it is read.
type Options struct {
	// VerifyOptions are passed to server.VerifyToken. Set ApplicationID (or MultiApp).
	server.VerifyOptions
	// CookieName is the cookie to read the token from when there is no Authorization header.
	// Default DefaultCookie.
	CookieName string
	// HeaderOnly reads the Authorization header only, never a cookie.
	HeaderOnly bool
}

var bearerRE = regexp.MustCompile(`(?i)^Bearer[ \t]+([A-Za-z0-9._~+/-]+=*)[ \t]*$`)

// BearerToken returns the token of an "Authorization: Bearer <token>" header value, or "".
func BearerToken(header string) string {
	m := bearerRE.FindStringSubmatch(header)
	if m == nil {
		return ""
	}
	return m[1]
}

// Token returns the access token of a request: the Authorization header first, then the
// cookie (unless opts.HeaderOnly). It returns "" when the request carries none.
func Token(r *http.Request, opts Options) string {
	if t := BearerToken(r.Header.Get("Authorization")); t != "" {
		return t
	}
	if opts.HeaderOnly {
		return ""
	}
	name := opts.CookieName
	if name == "" {
		name = DefaultCookie
	}
	if c, err := r.Cookie(name); err == nil {
		return c.Value
	}
	return ""
}

// SignedOut is the error answered to a request without a token: 401 "signed_out".
func SignedOut() *server.Error {
	return &server.Error{Status: http.StatusUnauthorized, Code: "signed_out", Message: "Sign in first."}
}

// Forbidden is the error answered when the user lacks a required label: 403 "forbidden".
func Forbidden() *server.Error {
	return &server.Error{Status: http.StatusForbidden, Code: "forbidden", Message: "You do not have access to this."}
}

// Authenticate verifies the access token of r. It returns the claims, or the error to answer
// with: 401 "signed_out" without a token, 401 "invalid_token" / "wrong_application" for a bad
// one, 403 "requirements_pending" for a restricted token.
func Authenticate(r *http.Request, opts Options) (*server.SessionClaims, *server.Error) {
	token := Token(r, opts)
	if token == "" {
		return nil, SignedOut()
	}
	claims, err := server.VerifyToken(r.Context(), token, opts.VerifyOptions)
	if err != nil {
		var fe *server.Error
		if errors.As(err, &fe) {
			return nil, fe
		}
		return nil, &server.Error{Status: http.StatusUnauthorized, Code: "invalid_token", Message: "Invalid token."}
	}
	return claims, nil
}

// HasLabel reports whether the claims carry label key with one of values (with no values:
// the label is present at all).
func HasLabel(claims *server.SessionClaims, key string, values ...string) bool {
	if claims == nil {
		return false
	}
	v, ok := claims.Labels[key]
	if !ok {
		return false
	}
	if len(values) == 0 {
		return true
	}
	for _, want := range values {
		if v.Has(want) {
			return true
		}
	}
	return false
}

// CheckLabel returns nil when the claims carry label key with one of values; 401 "signed_out"
// without claims; else 403 "forbidden".
func CheckLabel(claims *server.SessionClaims, key string, values ...string) *server.Error {
	if claims == nil {
		return SignedOut()
	}
	if !HasLabel(claims, key, values...) {
		return Forbidden()
	}
	return nil
}

// CheckFreshAuth returns nil when the claims are fresh enough (server.RequireFreshAuth); 401
// "signed_out" without claims; else 403 "step_up_required".
func CheckFreshAuth(claims *server.SessionClaims, opts server.FreshAuthOptions) *server.Error {
	if claims == nil {
		return SignedOut()
	}
	if err := server.RequireFreshAuth(claims, opts); err != nil {
		var fe *server.Error
		if errors.As(err, &fe) {
			return fe
		}
		return &server.Error{Status: http.StatusForbidden, Code: "step_up_required", Message: err.Error()}
	}
	return nil
}

// ErrorBody is the JSON body of an error answer, in the shape of Fox Login's own errors:
// {"error": {"code": …, "message": …}} (plus "details" when the error has any).
type ErrorBody struct {
	Error ErrorDetail `json:"error"`
}

// ErrorDetail is the inside of ErrorBody.
type ErrorDetail struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

// BodyOf returns the JSON body answered for e.
func BodyOf(e *server.Error) ErrorBody {
	return ErrorBody{Error: ErrorDetail{Code: e.Code, Message: e.Message, Details: e.Details}}
}

// StatusOf returns the HTTP status answered for e (401 when e carries none).
func StatusOf(e *server.Error) int {
	if e.Status == 0 {
		return http.StatusUnauthorized
	}
	return e.Status
}

// WriteError answers e as JSON with its status.
func WriteError(w http.ResponseWriter, e *server.Error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(StatusOf(e))
	_ = json.NewEncoder(w).Encode(BodyOf(e))
}

type userKey struct{}

// WithUser returns a copy of ctx carrying the claims (nil for a signed-out request).
func WithUser(ctx context.Context, claims *server.SessionClaims) context.Context {
	return context.WithValue(ctx, userKey{}, claims)
}

// User returns the verified claims RequireAuth or OptionalAuth put in ctx, or nil.
func User(ctx context.Context) *server.SessionClaims {
	c, _ := ctx.Value(userKey{}).(*server.SessionClaims)
	return c
}

// RequireAuth answers 401 (or 403 for a restricted token) without a valid token; else it
// puts the claims in the request context (see User) and calls next.
func RequireAuth(opts Options) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, e := Authenticate(r, opts)
			if e != nil {
				WriteError(w, e)
				return
			}
			next.ServeHTTP(w, r.WithContext(WithUser(r.Context(), claims)))
		})
	}
}

// OptionalAuth puts the claims in the request context, or nil without a valid token, and
// always calls next.
func OptionalAuth(opts Options) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, _ := Authenticate(r, opts)
			next.ServeHTTP(w, r.WithContext(WithUser(r.Context(), claims)))
		})
	}
}

// RequireLabel goes after RequireAuth: it answers 403 "forbidden" unless the user's token
// carries label key with one of values (with no values: the label at all), for example
// RequireLabel("role", "admin", "editor"). Labels are set from your backend
// (UsersService.SetLabels); users cannot set them themselves.
func RequireLabel(key string, values ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if e := CheckLabel(User(r.Context()), key, values...); e != nil {
				WriteError(w, e)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireFreshAuth goes after RequireAuth: it answers 403 "step_up_required" (details.factor
// "password" or "mfa") unless the user authenticated recently or strongly enough.
func RequireFreshAuth(opts server.FreshAuthOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if e := CheckFreshAuth(User(r.Context()), opts); e != nil {
				WriteError(w, e)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
