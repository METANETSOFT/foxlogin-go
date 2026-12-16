module github.com/METANETSOFT/foxlogin-go/echo

go 1.22.0

require (
	github.com/METANETSOFT/foxlogin-go v1.12.0
	github.com/golang-jwt/jwt/v5 v5.4.0
	github.com/labstack/echo/v4 v4.13.3
)

require (
	github.com/cloudflare/circl v1.6.3 // indirect
	github.com/labstack/gommon v0.4.2 // indirect
	github.com/mattn/go-colorable v0.1.13 // indirect
	github.com/mattn/go-isatty v0.0.20 // indirect
	github.com/valyala/bytebufferpool v1.0.0 // indirect
	github.com/valyala/fasttemplate v1.2.2 // indirect
	golang.org/x/crypto v0.31.0 // indirect
	golang.org/x/net v0.33.0 // indirect
	golang.org/x/sys v0.28.0 // indirect
	golang.org/x/text v0.21.0 // indirect
)

// Builds against the SDK in this repository. Ignored by modules that depend on this one; a
// release of this module requires the foxlogin-go release that has the nethttp package.
replace github.com/METANETSOFT/foxlogin-go => ../
