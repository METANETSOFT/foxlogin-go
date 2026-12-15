// Package foxecho is the Echo (v4) middleware of the Fox Login server SDK. It is its own Go
// module, so Echo is downloaded and compiled only by applications that import it; the SDK
// module (github.com/METANETSOFT/foxlogin-go) does not depend on Echo.
//
//	import foxecho "github.com/METANETSOFT/foxlogin-go/echo"
//
//	auth := foxecho.Options{VerifyOptions: server.VerifyOptions{ApplicationID: "app_…"}}
//	api := e.Group("/api", foxecho.RequireAuth(auth))
//	api.GET("/me", func(c echo.Context) error { return c.JSON(200, map[string]string{"id": foxecho.User(c).Subject}) })
//	api.DELETE("/users/:id", deleteUser, foxecho.RequireLabel("role", "admin"))
//
// The token is read from "Authorization: Bearer …", else from the "foxlogin_token" cookie.
// Errors are answered as {"error": {"code", "message"}}: 401 without a valid token, 403 for a
// restricted token, a missing label or a step-up.
package foxecho

import (
	"github.com/METANETSOFT/foxlogin-go/nethttp"
	"github.com/METANETSOFT/foxlogin-go/server"
	"github.com/labstack/echo/v4"
)

// Options configures the middlewares: how the token is verified and where it is read.
type Options = nethttp.Options

// DefaultCookie is the cookie the token is read from without an Authorization header.
const DefaultCookie = nethttp.DefaultCookie

// ContextKey is the echo.Context key the verified claims are stored under.
const ContextKey = "foxUser"

// User returns the verified claims RequireAuth or OptionalAuth stored, or nil. They are also
// in c.Request().Context() (nethttp.User), for code that only sees the *http.Request.
func User(c echo.Context) *server.SessionClaims {
	claims, _ := c.Get(ContextKey).(*server.SessionClaims)
	return claims
}

func answer(c echo.Context, e *server.Error) error {
	return c.JSON(nethttp.StatusOf(e), nethttp.BodyOf(e))
}

func set(c echo.Context, claims *server.SessionClaims) {
	c.Set(ContextKey, claims)
	c.SetRequest(c.Request().WithContext(nethttp.WithUser(c.Request().Context(), claims)))
}

// RequireAuth answers 401 (or 403 for a restricted token) without a valid token; else it
// stores the claims (see User) and goes on.
func RequireAuth(opts Options) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			claims, e := nethttp.Authenticate(c.Request(), opts)
			if e != nil {
				return answer(c, e)
			}
			set(c, claims)
			return next(c)
		}
	}
}

// OptionalAuth stores the claims, or nil without a valid token, and always goes on.
func OptionalAuth(opts Options) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			claims, _ := nethttp.Authenticate(c.Request(), opts)
			set(c, claims)
			return next(c)
		}
	}
}

// RequireLabel goes after RequireAuth: it answers 403 "forbidden" unless the token carries
// label key with one of values (with no values: the label at all).
func RequireLabel(key string, values ...string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			if e := nethttp.CheckLabel(User(c), key, values...); e != nil {
				return answer(c, e)
			}
			return next(c)
		}
	}
}

// RequireFreshAuth goes after RequireAuth: it answers 403 "step_up_required" unless the user
// authenticated recently or strongly enough.
func RequireFreshAuth(opts server.FreshAuthOptions) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			if e := nethttp.CheckFreshAuth(User(c), opts); e != nil {
				return answer(c, e)
			}
			return next(c)
		}
	}
}
