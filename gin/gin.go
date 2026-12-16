// Package foxgin is the Gin middleware of the Fox Login server SDK. It is its own Go module, so
// Gin is downloaded and compiled only by applications that import it; the SDK module
// (github.com/METANETSOFT/foxlogin-go) does not depend on Gin.
//
//	import foxgin "github.com/METANETSOFT/foxlogin-go/gin"
//
//	auth := foxgin.Options{VerifyOptions: server.VerifyOptions{ApplicationID: "app_…"}}
//	api := r.Group("/api", foxgin.RequireAuth(auth))
//	api.GET("/me", func(c *gin.Context) { c.JSON(200, gin.H{"id": foxgin.User(c).Subject}) })
//	api.DELETE("/users/:id", foxgin.RequireLabel("role", "admin"), deleteUser)
//
// The token is read from "Authorization: Bearer …", else from the "foxlogin_token" cookie.
// Errors are answered as {"error": {"code", "message"}}: 401 without a valid token, 403 for a
// restricted token, a missing label or a step-up.
package foxgin

import (
	"github.com/METANETSOFT/foxlogin-go/nethttp"
	"github.com/METANETSOFT/foxlogin-go/server"
	"github.com/gin-gonic/gin"
)

// Options configures the middlewares: how the token is verified and where it is read.
type Options = nethttp.Options

// DefaultCookie is the cookie the token is read from without an Authorization header.
const DefaultCookie = nethttp.DefaultCookie

// ContextKey is the gin.Context key the verified claims are stored under.
const ContextKey = "foxUser"

// User returns the verified claims RequireAuth or OptionalAuth stored, or nil. They are also
// in c.Request.Context() (nethttp.User), for code that only sees the *http.Request.
func User(c *gin.Context) *server.SessionClaims {
	v, _ := c.Get(ContextKey)
	claims, _ := v.(*server.SessionClaims)
	return claims
}

func abort(c *gin.Context, e *server.Error) {
	c.AbortWithStatusJSON(nethttp.StatusOf(e), nethttp.BodyOf(e))
}

func set(c *gin.Context, claims *server.SessionClaims) {
	c.Set(ContextKey, claims)
	c.Request = c.Request.WithContext(nethttp.WithUser(c.Request.Context(), claims))
}

// RequireAuth answers 401 (or 403 for a restricted token) without a valid token; else it
// stores the claims (see User) and goes on.
func RequireAuth(opts Options) gin.HandlerFunc {
	return func(c *gin.Context) {
		claims, e := nethttp.Authenticate(c.Request, opts)
		if e != nil {
			abort(c, e)
			return
		}
		set(c, claims)
		c.Next()
	}
}

// OptionalAuth stores the claims, or nil without a valid token, and always goes on.
func OptionalAuth(opts Options) gin.HandlerFunc {
	return func(c *gin.Context) {
		claims, _ := nethttp.Authenticate(c.Request, opts)
		set(c, claims)
		c.Next()
	}
}

// RequireLabel goes after RequireAuth: it answers 403 "forbidden" unless the token carries
// label key with one of values (with no values: the label at all).
func RequireLabel(key string, values ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if e := nethttp.CheckLabel(User(c), key, values...); e != nil {
			abort(c, e)
			return
		}
		c.Next()
	}
}

// RequireFreshAuth goes after RequireAuth: it answers 403 "step_up_required" unless the user
// authenticated recently or strongly enough.
func RequireFreshAuth(opts server.FreshAuthOptions) gin.HandlerFunc {
	return func(c *gin.Context) {
		if e := nethttp.CheckFreshAuth(User(c), opts); e != nil {
			abort(c, e)
			return
		}
		c.Next()
	}
}
