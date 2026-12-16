// Package server is the Fox Login SDK for the server side: backend code only, with a secret
// key ("sk_live_…") or an organization API key ("fk_live_…"), never shipped to a browser or
// app.
//
//	import "github.com/METANETSOFT/foxlogin-go/server"
//
//	srv, err := server.New(server.Options{SecretKey: os.Getenv("FOXLOGIN_SECRET_KEY")})
//	users, err := srv.Users.Batch(ctx, appID, ids)
//	claims, err := server.VerifyToken(ctx, accessToken, server.VerifyOptions{ApplicationID: appID})
//
// FoxLoginServer is the Management API client (AdminClient, AdminOptions and NewAdminClient
// are its earlier names); VerifyToken checks Fox Login access tokens. It does not import the
// frontend client. The frontend side is github.com/METANETSOFT/foxlogin-go/frontend.
package server
