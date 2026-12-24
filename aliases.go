package foxlogin

import (
	"context"
	"crypto/ed25519"

	"github.com/METANETSOFT/foxlogin-go/frontend"
	"github.com/METANETSOFT/foxlogin-go/frontend/hosted"
	"github.com/METANETSOFT/foxlogin-go/frontend/invitations"
	"github.com/METANETSOFT/foxlogin-go/frontend/magiclink"
	"github.com/METANETSOFT/foxlogin-go/frontend/mfa"
	"github.com/METANETSOFT/foxlogin-go/frontend/passkeys"
	"github.com/METANETSOFT/foxlogin-go/frontend/sms"
	"github.com/METANETSOFT/foxlogin-go/frontend/social"
	"github.com/METANETSOFT/foxlogin-go/server"
)

// The root package keeps every name of earlier versions. Each is the same type as in the
// frontend, frontend/<feature> or server package it now lives in.

// Shared types.
type (
	Error              = frontend.Error
	User               = frontend.User
	TokenPair          = frontend.TokenPair
	Session            = frontend.Session
	FieldRule          = frontend.FieldRule
	CustomField        = frontend.CustomField
	AppConfig          = frontend.AppConfig
	AppRegions         = frontend.AppRegions
	ProviderState      = frontend.ProviderState
	CountryRestriction = frontend.CountryRestriction
	Passkey            = frontend.Passkey
	InvitationInfo     = frontend.InvitationInfo
	Labels             = frontend.Labels
	LabelValue         = frontend.LabelValue
	DiscoveryDocument  = frontend.DiscoveryDocument
	DiscoveryOperation = frontend.DiscoveryOperation
	DiscoveryRegion    = frontend.DiscoveryRegion
	RequestOptions     = frontend.RequestOptions
	Identifier         = frontend.Identifier
	AppIdentifiers     = frontend.AppIdentifiers
	RequirementDetails = frontend.RequirementDetails
	RequirementVerify  = frontend.RequirementVerify
)

// Frontend core (package frontend).
type (
	ClientOptions                 = frontend.Options
	SessionStorage                = frontend.SessionStorage
	AuthState                     = frontend.AuthState
	SignUpInput                   = frontend.SignUpInput
	SignUpResult                  = frontend.SignUpResult
	VerifySignUpInput             = frontend.VerifySignUpInput
	SignInInput                   = frontend.SignInInput
	SignInResult                  = frontend.SignInResult
	VerifyMfaInput                = frontend.VerifyMfaInput
	SendSignInCodeInput           = frontend.SendSignInCodeInput
	SignInWithCodeInput           = frontend.SignInWithCodeInput
	StartPasswordResetInput       = frontend.StartPasswordResetInput
	ConfirmPasswordResetInput     = frontend.ConfirmPasswordResetInput
	StartSignUpInput              = frontend.StartSignUpInput
	CheckSignUpCodeInput          = frontend.CheckSignUpCodeInput
	CompleteSignUpInput           = frontend.CompleteSignUpInput
	ConfirmPasswordResetLinkInput = frontend.ConfirmPasswordResetLinkInput
	UpdateProfileInput            = frontend.UpdateProfileInput
	CheckAvailabilityInput        = frontend.CheckAvailabilityInput
	Availability                  = frontend.Availability
	IPCheckResult                 = frontend.IPCheckResult
	LocateInput                   = frontend.LocateInput
	LocateResult                  = frontend.LocateResult
	PKCE                          = frontend.PKCE
	PendingRequirements           = frontend.PendingRequirements
	IdentifierList                = frontend.IdentifierList
	IdentifierFactors             = frontend.IdentifierFactors
	IdentifierChange              = frontend.IdentifierChange
	IdentifierChangeStep          = frontend.IdentifierChangeStep
	StartIdentifierChangeInput    = frontend.StartIdentifierChangeInput
	ChangePasskeyOptions          = frontend.ChangePasskeyOptions
	StrongFactorInput             = frontend.StrongFactorInput
	IdentifiersUpdate             = frontend.IdentifiersUpdate
	IdentifierDispute             = frontend.IdentifierDispute
)

// Social sign-in (package frontend/social).
type (
	GoogleSignInURLInput      = social.GoogleSignInURLInput
	CompleteGoogleSignUpInput = social.CompleteGoogleSignUpInput
	OAuthSignInURLInput       = social.OAuthSignInURLInput
	GoogleRedirectResult      = frontend.RedirectResult
)

// Magic links (package frontend/magiclink).
type (
	SendMagicLinkInput           = magiclink.SendInput
	SignInWithMagicLinkInput     = magiclink.SignInInput
	SignInWithMagicLinkCodeInput = magiclink.SignInWithCodeInput
)

// Passkeys (package frontend/passkeys).
type (
	PasskeyChallenge               = passkeys.Challenge
	FinishPasskeyRegistrationInput = passkeys.FinishRegistrationInput
	FinishPasskeyInput             = passkeys.FinishSignInInput
	FinishPasskeyMfaInput          = passkeys.FinishMfaInput
)

// Two-factor authentication and step-up (package frontend/mfa).
type (
	SetupTotpInput    = mfa.SetupTotpInput
	TotpSetup         = mfa.TotpSetup
	EnableTotpInput   = mfa.EnableTotpInput
	TotpEnabled       = mfa.TotpEnabled
	DisableTotpInput  = mfa.DisableTotpInput
	SetupSmsMfaInput  = mfa.SetupSmsInput
	EnableSmsMfaInput = mfa.EnableSmsInput
	SmsMfaEnabled     = mfa.SmsEnabled
	StepUpInput       = mfa.StepUpInput
	StepUpResult      = mfa.StepUpResult
)

// SMS sign-in (package frontend/sms).
type (
	SendSmsCodeInput   = sms.SendCodeInput
	SignInWithSmsInput = sms.SignInInput
)

// Hosted pages (package frontend/hosted).
type (
	HostedSignInURLInput    = hosted.SignInURLInput
	ExchangeHostedCodeInput = hosted.ExchangeCodeInput
	HostedRedirectInput     = hosted.RedirectInput
	HostedSignOutURLInput   = hosted.SignOutURLInput
)

// Invitations (package frontend/invitations).
type AcceptInvitationInput = invitations.AcceptInput

// Server side (package server).
type (
	FoxLoginServer          = server.FoxLoginServer
	AdminClient             = server.AdminClient
	AdminOptions            = server.AdminOptions
	Application             = server.Application
	ApplicationsService     = server.ApplicationsService
	CreateApplicationInput  = server.CreateApplicationInput
	UpdateApplicationInput  = server.UpdateApplicationInput
	UpdateApplicationSignIn = server.UpdateApplicationSignIn
	TokensService           = server.TokensService
	TokenVerification       = server.TokenVerification
	OrganizationService     = server.OrganizationService
	ClaimLink               = server.ClaimLink
	UsersService            = server.UsersService
	CreateUserInput         = server.CreateUserInput
	UserBatch               = server.UserBatch
	InvitationsService      = server.InvitationsService
	CreateInvitationInput   = server.CreateInvitationInput
	BulkInvitationsInput    = server.BulkInvitationsInput
	BulkInvitationItem      = server.BulkInvitationItem
	BulkInvitationsResult   = server.BulkInvitationsResult
	ListInvitationsInput    = server.ListInvitationsInput
	InvitationList          = server.InvitationList
	UserInvitation          = server.UserInvitation
	ProvidersService        = server.ProvidersService
	Provider                = server.Provider
	ProviderCredentials     = server.ProviderCredentials
	UpdateProviderInput     = server.UpdateProviderInput
	SessionClaims           = server.SessionClaims
	VerificationKey         = server.VerificationKey
	VerificationKeySource   = server.VerificationKeySource
	KeySource               = server.KeySource
	JWKSKeySource           = server.JWKSKeySource
	VerifyOptions           = server.VerifyOptions
	FreshAuthOptions        = server.FreshAuthOptions
	ListUsersInput          = server.ListUsersInput
	UserList                = server.UserList
	UserIdentifiers         = server.UserIdentifiers
	AddIdentifierInput      = server.AddIdentifierInput
	UpdateIdentifierInput   = server.UpdateIdentifierInput
	IdentifierWriteResult   = server.IdentifierWriteResult
	LinksService            = server.LinksService
	VerifyLinkOptions       = server.VerifyLinkOptions
	LinkVerification        = server.LinkVerification
	LinkIdentifier          = server.LinkIdentifier
)

// Identifier kinds (Identifier.Kind, IdentifierKind).
const (
	IdentifierEmail    = frontend.IdentifierEmail
	IdentifierPhone    = frontend.IdentifierPhone
	IdentifierUsername = frontend.IdentifierUsername
)

// Field modes (FieldRule.Mode, CustomField.Mode, AppIdentifiers).
const (
	FieldOff      = frontend.FieldOff
	FieldOptional = frontend.FieldOptional
	FieldRequired = frontend.FieldRequired
)

// Requirements of a "requirements" sign-in (SignInResult.Requirements).
const (
	RequirementDataRequired         = frontend.RequirementDataRequired
	RequirementMFASetupRequired     = frontend.RequirementMFASetupRequired
	RequirementVerificationRequired = frontend.RequirementVerificationRequired
)

// Identifier change actions and steps.
const (
	IdentifierActionAdd    = frontend.IdentifierActionAdd
	IdentifierActionChange = frontend.IdentifierActionChange
	IdentifierActionDelete = frontend.IdentifierActionDelete
	StepOldCode            = frontend.StepOldCode
	StepFactor             = frontend.StepFactor
	StepNewCode            = frontend.StepNewCode
)

// Error codes (Error.Code); see HasCode.
const (
	CodeStrongFactorRequired        = frontend.CodeStrongFactorRequired
	CodeLinkStale                   = frontend.CodeLinkStale
	CodeLinkOtherBrowser            = frontend.CodeLinkOtherBrowser
	CodeMagicLinkNotStarted         = frontend.CodeMagicLinkNotStarted
	CodeRequirementsPending         = frontend.CodeRequirementsPending
	CodeIdentifierTaken             = frontend.CodeIdentifierTaken
	CodeIdentifierChangeRequired    = frontend.CodeIdentifierChangeRequired
	CodeIdentifierChange2FARequired = frontend.CodeIdentifierChange2FARequired
	CodeLastIdentifier              = frontend.CodeLastIdentifier
	CodeRequiredIdentifier          = frontend.CodeRequiredIdentifier
	CodeIdentifiersFrozen           = frontend.CodeIdentifiersFrozen
	CodeLabelsNotAllowed            = frontend.CodeLabelsNotAllowed
	CodeMissingIdentifier           = frontend.CodeMissingIdentifier
	CodePlanLimit                   = frontend.CodePlanLimit
	CodeCustomFieldNotDeletable     = frontend.CodeCustomFieldNotDeletable
	CodeInvalidEmail                = frontend.CodeInvalidEmail
	CodeInvalidPhone                = frontend.CodeInvalidPhone
	CodeInvalidUsername             = frontend.CodeInvalidUsername
)

// HasCode reports whether err is (or wraps) an *Error with this code.
func HasCode(err error, code string) bool { return frontend.HasCode(err, code) }

// IdentifierKind reads what a sign-in box holds (see frontend.IdentifierKind).
func IdentifierKind(typed, defaultCallingCode string) (kind, value string) {
	return frontend.IdentifierKind(typed, defaultCallingCode)
}

// DiscoveryPath is where every Fox Login host serves the discovery document: which regions
// exist, their hosts, the key sets, and the method, path and kind of server of every operation
// (SDK contract 0.11).
const DiscoveryPath = server.DiscoveryPath

// DefaultDiscoveryBaseURL is the host the discovery document is read from when nothing else
// is configured (the server side: AdminClient, VerifyToken).
const DefaultDiscoveryBaseURL = server.DefaultDiscoveryBaseURL

// BaseURLEnv is the environment variable that names the deployment root where the discovery
// document is served (e.g. https://api-staging.foxlogin.app). Explicit BaseURL / DiscoveryURL
// options win over it; it wins over the built-in hosts.
const BaseURLEnv = server.BaseURLEnv

// Issuer is the issuer every Fox Login access token carries.
const Issuer = server.Issuer

// DefaultJWKSURL is the default JSON Web Key Set endpoint used to verify tokens.
const DefaultJWKSURL = server.DefaultJWKSURL

// AdminManagementBaseURL is the built-in Management API host, used until the discovery
// document (its management_api) has been read.
const AdminManagementBaseURL = server.AdminManagementBaseURL

// Token signature algorithms Fox Login issues. An application's tokens use one of them (its
// token_alg setting).
const (
	AlgEdDSA   = server.AlgEdDSA
	AlgMLDSA44 = server.AlgMLDSA44
)

// EnvBaseURL returns FOXLOGIN_BASE_URL, trimmed and without trailing slashes; "" when it is
// unset or empty.
func EnvBaseURL() string { return frontend.EnvBaseURL() }

// RegionFromPublishableKey extracts the region from a publishable key such as
// "pk_live_eu_abc123" ("eu"). See frontend.RegionFromPublishableKey.
func RegionFromPublishableKey(key string) (string, error) {
	return frontend.RegionFromPublishableKey(key)
}

// NewMemoryStorage returns a SessionStorage that keeps the session in memory only: it is lost
// when the process exits. This is the default.
func NewMemoryStorage() SessionStorage { return frontend.NewMemoryStorage() }

// NewPKCE returns a random code verifier (43 characters) and its S256 challenge, for the hosted
// pages and for magic links whose verifier the application keeps itself.
func NewPKCE() (*PKCE, error) { return frontend.NewPKCE() }

// IsValidEmail reports whether an email address is well formed (the server's check).
func IsValidEmail(email string) bool { return frontend.IsValidEmail(email) }

// NormalizePhone returns a phone number in E.164 form, and whether it is an international
// number.
func NormalizePhone(phone string) (normalized string, ok bool) {
	return frontend.NormalizePhone(phone)
}

// IsValidPhone reports whether a phone number is an international number.
func IsValidPhone(phone string) bool { return frontend.IsValidPhone(phone) }

// IsValidUsername reports whether a username is well formed.
func IsValidUsername(username string) bool { return frontend.IsValidUsername(username) }

// StringLabels builds Labels from single string values.
func StringLabels(m map[string]string) Labels { return frontend.StringLabels(m) }

// Label is a single-value label.
func Label(value string) LabelValue { return frontend.Label(value) }

// LabelList is a list label.
func LabelList(values ...string) LabelValue { return frontend.LabelList(values...) }

// NewAdminClient creates the Management API client (server.New).
func NewAdminClient(opts AdminOptions) (*AdminClient, error) { return server.New(opts) }

// VerifyToken verifies a Fox Login access token (server.VerifyToken).
func VerifyToken(ctx context.Context, token string, opts VerifyOptions) (*SessionClaims, error) {
	return server.VerifyToken(ctx, token, opts)
}

// RequireFreshAuth checks that the user authenticated recently (server.RequireFreshAuth).
func RequireFreshAuth(claims *SessionClaims, opts FreshAuthOptions) error {
	return server.RequireFreshAuth(claims, opts)
}

// NewStaticKeySource returns a KeySource with fixed Ed25519 keys (server.NewStaticKeySource).
func NewStaticKeySource(keys map[string]ed25519.PublicKey) KeySource {
	return server.NewStaticKeySource(keys)
}

// NewStaticJWKS returns a KeySource from a JWKS document (server.NewStaticJWKS).
func NewStaticJWKS(jwksJSON []byte) (KeySource, error) { return server.NewStaticJWKS(jwksJSON) }

// NewJWKSKeySource returns a KeySource that fetches and caches a JWKS URL
// (server.NewJWKSKeySource).
func NewJWKSKeySource(url string) *JWKSKeySource { return server.NewJWKSKeySource(url) }

// Nested settings of UpdateApplicationInput (package server).
type (
	UpdateApplicationIdentifiers   = server.UpdateApplicationIdentifiers
	UpdateApplicationPassword      = server.UpdateApplicationPassword
	UpdateApplicationLockout       = server.UpdateApplicationLockout
	UpdateApplicationSession       = server.UpdateApplicationSession
	UpdateApplicationPasswordReset = server.UpdateApplicationPasswordReset
	UpdateApplicationSignUp        = server.UpdateApplicationSignUp
	UpdateApplicationMFA           = server.UpdateApplicationMFA
)
