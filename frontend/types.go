package frontend

import "github.com/METANETSOFT/foxlogin-go/internal/core"

// The types the frontend client shares with the feature packages and the server package.
type (
	// Error is returned (wrapped, where relevant) by every call that fails; see errors.As.
	Error = core.Error
	// User is a Fox Login end user.
	User = core.User
	// TokenPair is the access/refresh token pair of a session.
	TokenPair = core.TokenPair
	// Session is a TokenPair plus the signed-in User.
	Session = core.Session
	// FieldRule says whether a built-in user field is shown at sign-up.
	FieldRule = core.FieldRule
	// CustomField is one of the application's own user fields.
	CustomField = core.CustomField
	// AppConfig is the application's public configuration (GetAppConfig).
	AppConfig = core.AppConfig
	// AppRegions is the application's region map.
	AppRegions = core.AppRegions
	// ProviderState is whether a sign-in provider is on.
	ProviderState = core.ProviderState
	// Passkey is one of a user's passkeys.
	Passkey = core.Passkey
	// InvitationInfo is what an invitation link invites to.
	InvitationInfo = core.InvitationInfo
	// CountryRestriction limits which countries may sign up to an application.
	CountryRestriction = core.CountryRestriction
	// Labels are a user's labels.
	Labels = core.Labels
	// LabelValue is one label value: a string or a list of strings.
	LabelValue = core.LabelValue
	// SessionStorage is where the client keeps the session between runs.
	SessionStorage = core.SessionStorage
	// SignUpResult is the {Status} result of calls that send something.
	SignUpResult = core.SignUpResult
	// SignInResult is the result of a sign-in-shaped call.
	SignInResult = core.SignInResult
	// RedirectResult is the result of handling a sign-in return page.
	RedirectResult = core.RedirectResult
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
	// AppIdentifiers says which identifiers the application takes.
	AppIdentifiers = core.AppIdentifiers
	// RequirementDetails says what a "requirements" sign-in still needs.
	RequirementDetails = core.RequirementDetails
	// RequirementVerify is a value that must be verified with a code.
	RequirementVerify = core.RequirementVerify
)

// Identifier kinds (Identifier.Kind, IdentifierKind).
const (
	IdentifierEmail    = core.IdentifierEmail
	IdentifierPhone    = core.IdentifierPhone
	IdentifierUsername = core.IdentifierUsername
)

// Field modes (FieldRule.Mode, CustomField.Mode, AppIdentifiers).
const (
	FieldOff      = core.FieldOff
	FieldOptional = core.FieldOptional
	FieldRequired = core.FieldRequired
)

// Requirements of a "requirements" sign-in (SignInResult.Requirements).
const (
	RequirementDataRequired         = core.RequirementDataRequired
	RequirementMFASetupRequired     = core.RequirementMFASetupRequired
	RequirementVerificationRequired = core.RequirementVerificationRequired
)

// Error codes (Error.Code); see HasCode.
const (
	CodeStrongFactorRequired        = core.CodeStrongFactorRequired
	CodeLinkStale                   = core.CodeLinkStale
	CodeLinkOtherBrowser            = core.CodeLinkOtherBrowser
	CodeMagicLinkNotStarted         = core.CodeMagicLinkNotStarted
	CodeRequirementsPending         = core.CodeRequirementsPending
	CodeIdentifierTaken             = core.CodeIdentifierTaken
	CodeIdentifierChangeRequired    = core.CodeIdentifierChangeRequired
	CodeIdentifierChange2FARequired = core.CodeIdentifierChange2FARequired
	CodeLastIdentifier              = core.CodeLastIdentifier
	CodeRequiredIdentifier          = core.CodeRequiredIdentifier
	CodeIdentifiersFrozen           = core.CodeIdentifiersFrozen
	CodeLabelsNotAllowed            = core.CodeLabelsNotAllowed
	CodeMissingIdentifier           = core.CodeMissingIdentifier
	CodePlanLimit                   = core.CodePlanLimit
	CodeCustomFieldNotDeletable     = core.CodeCustomFieldNotDeletable
	CodeInvalidEmail                = core.CodeInvalidEmail
	CodeInvalidPhone                = core.CodeInvalidPhone
	CodeInvalidUsername             = core.CodeInvalidUsername
)

// HasCode reports whether err is (or wraps) an *Error with this code.
func HasCode(err error, code string) bool { return core.HasCode(err, code) }

// IdentifierKind reads what a sign-in box holds: the kind ("email", "phone" or "username")
// and the value to send. defaultCallingCode is AppIdentifiers.DefaultCallingCode ("" for
// none).
func IdentifierKind(typed, defaultCallingCode string) (kind, value string) {
	return core.IdentifierKind(typed, defaultCallingCode)
}

// DiscoveryPath is where every Fox Login host serves the discovery document.
const DiscoveryPath = core.DiscoveryPath

// BaseURLEnv is the environment variable that names the deployment root where the discovery
// document is served (FOXLOGIN_BASE_URL). Explicit BaseURL / DiscoveryURL options win.
const BaseURLEnv = core.BaseURLEnv

// EnvBaseURL returns FOXLOGIN_BASE_URL, trimmed and without trailing slashes; "" when unset.
func EnvBaseURL() string { return core.EnvBaseURL() }

// NewMemoryStorage returns a SessionStorage that keeps the session in memory only (the
// default).
func NewMemoryStorage() SessionStorage { return core.NewMemoryStorage() }

// IsValidEmail reports whether an email address is well formed (the server's check).
func IsValidEmail(email string) bool { return core.IsValidEmail(email) }

// NormalizePhone returns a phone number in E.164 form, and whether it is an international
// number.
func NormalizePhone(phone string) (normalized string, ok bool) { return core.NormalizePhone(phone) }

// IsValidPhone reports whether a phone number is an international number.
func IsValidPhone(phone string) bool { return core.IsValidPhone(phone) }

// IsValidUsername reports whether a username is well formed.
func IsValidUsername(username string) bool { return core.IsValidUsername(username) }

// StringLabels builds Labels from single string values.
func StringLabels(m map[string]string) Labels { return core.StringLabels(m) }

// Label is a single-value label.
func Label(value string) LabelValue { return core.Label(value) }

// LabelList is a list label.
func LabelList(values ...string) LabelValue { return core.LabelList(values...) }
