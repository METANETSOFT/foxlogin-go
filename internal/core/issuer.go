package core

// Issuer is the issuer every Fox Login access token carries.
const Issuer = "https://api.foxlogin.app"

// DefaultJWKSURL is the default JSON Web Key Set endpoint used to verify tokens.
const DefaultJWKSURL = Issuer + "/.well-known/jwks.json"
