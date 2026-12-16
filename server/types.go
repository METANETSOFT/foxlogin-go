package server

import (
	"time"

	"github.com/METANETSOFT/foxlogin-go/internal/core"
)

// AdminClient is FoxLoginServer under its earlier name.
type AdminClient = FoxLoginServer

// AdminOptions is Options under its earlier name.
type AdminOptions = Options

// NewAdminClient is New under its earlier name.
func NewAdminClient(opts Options) (*FoxLoginServer, error) { return New(opts) }

// The types the server package shares with the frontend packages.
type (
	// Error is returned (wrapped, where relevant) by every call that fails; see errors.As.
	Error = core.Error
	// User is a Fox Login end user.
	User = core.User
	// Passkey is one of a user's passkeys.
	Passkey = core.Passkey
	// UserInvitation is an invitation as the Management API returns it.
	UserInvitation = core.UserInvitation
	// Provider is a sign-in provider of an application as the Management API returns it.
	Provider = core.Provider
	// CountryRestriction limits which countries may sign up to an application.
	CountryRestriction = core.CountryRestriction
	// Labels are a user's labels.
	Labels = core.Labels
	// LabelValue is one label value: a string or a list of strings.
	LabelValue = core.LabelValue
	// DiscoveryDocument is the discovery document.
	DiscoveryDocument = core.DiscoveryDocument
	// DiscoveryOperation is one operation of the discovery document.
	DiscoveryOperation = core.DiscoveryOperation
	// DiscoveryRegion is one region of the discovery document.
	DiscoveryRegion = core.DiscoveryRegion
	// RequestOptions are the values of an operation sent with Request.
	RequestOptions = core.RequestOptions
	// Identifier is one sign-in identifier of a user (email, phone or username).
	Identifier = core.Identifier
)

// Identifier kinds (Identifier.Kind).
const (
	IdentifierEmail    = core.IdentifierEmail
	IdentifierPhone    = core.IdentifierPhone
	IdentifierUsername = core.IdentifierUsername
)

// Error codes (Error.Code); see HasCode.
const (
	CodeStrongFactorRequired     = core.CodeStrongFactorRequired
	CodeLinkStale                = core.CodeLinkStale
	CodeRequirementsPending      = core.CodeRequirementsPending
	CodeIdentifierTaken          = core.CodeIdentifierTaken
	CodeIdentifierChangeRequired = core.CodeIdentifierChangeRequired
	CodeLastIdentifier           = core.CodeLastIdentifier
	CodeRequiredIdentifier       = core.CodeRequiredIdentifier
	CodeIdentifiersFrozen        = core.CodeIdentifiersFrozen
	CodeLabelsNotAllowed         = core.CodeLabelsNotAllowed
	CodeGuestDisabled            = core.CodeGuestDisabled
	CodeMissingIdentifier        = core.CodeMissingIdentifier
	CodePlanLimit                = core.CodePlanLimit
	CodeCustomFieldNotDeletable  = core.CodeCustomFieldNotDeletable
	CodeInvalidEmail             = core.CodeInvalidEmail
	CodeInvalidPhone             = core.CodeInvalidPhone
	CodeInvalidUsername          = core.CodeInvalidUsername
)

// HasCode reports whether err is (or wraps) an *Error with this code.
func HasCode(err error, code string) bool { return core.HasCode(err, code) }

// Issuer is the issuer every Fox Login access token carries.
const Issuer = core.Issuer

// DefaultJWKSURL is the default JSON Web Key Set endpoint used to verify tokens.
const DefaultJWKSURL = core.DefaultJWKSURL

// DiscoveryPath is where every Fox Login host serves the discovery document.
const DiscoveryPath = core.DiscoveryPath

// DefaultDiscoveryBaseURL is the host the discovery document is read from when nothing else
// is configured.
const DefaultDiscoveryBaseURL = core.DefaultDiscoveryBaseURL

// BaseURLEnv is the environment variable that names the deployment root (FOXLOGIN_BASE_URL).
const BaseURLEnv = core.BaseURLEnv

// EnvBaseURL returns FOXLOGIN_BASE_URL, trimmed and without trailing slashes; "" when unset.
func EnvBaseURL() string { return core.EnvBaseURL() }

// StringLabels builds Labels from single string values.
func StringLabels(m map[string]string) Labels { return core.StringLabels(m) }

// Label is a single-value label.
func Label(value string) LabelValue { return core.Label(value) }

// LabelList is a list label.
func LabelList(values ...string) LabelValue { return core.LabelList(values...) }

// Test hooks for the root package's tests (see internal/core).
func init() {
	core.ServerDiscoveryOf = func(x any) (*core.Discovery, bool) {
		if s, ok := x.(*FoxLoginServer); ok {
			return s.discovery, true
		}
		return nil, false
	}
	core.AgeJWKSCache = func(x any, d time.Duration) {
		j := x.(*JWKSKeySource)
		j.mu.Lock()
		defer j.mu.Unlock()
		j.fetched = j.fetched.Add(-d)
	}
	core.VerifyMLDSA44 = verifyMLDSA44
}
