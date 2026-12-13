// Package core holds what the frontend client, its feature packages and the server package
// share: errors, the HTTP call, the discovery document, labels, validation and the common
// types. It is internal: applications import github.com/METANETSOFT/foxlogin-go/frontend (and
// its feature packages), .../server or the all-in-one root package, which re-export what they
// need.
package core
