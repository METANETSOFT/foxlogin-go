package core

import "encoding/json"

// User is a Fox Login end user as returned by the client and admin APIs.
//
// A user signs in with an email address, a phone number (E.164) or a username; any of them
// may be missing (Email is nil for a user without an email address). Email, Phone and Username
// are the primary value of each kind; Identifiers lists every value.
type User struct {
	ID     string `json:"id"`
	Region string `json:"region"`
	// Email is the primary email address, or nil when the user has none.
	Email         *string `json:"email"`
	EmailVerified bool    `json:"email_verified"`
	// Phone is the primary phone number (E.164), or nil when the user has none.
	Phone         *string `json:"phone,omitempty"`
	PhoneVerified bool    `json:"phone_verified,omitempty"`
	// Username is the primary username, or nil when the user has none.
	Username *string `json:"username,omitempty"`
	// Identifiers are every sign-in identifier of the user, when the server sends them.
	Identifiers []Identifier `json:"identifiers,omitempty"`
	// Frozen is true while identifier changes are frozen (a change was disputed), where the
	// server sends it.
	Frozen bool `json:"frozen,omitempty"`
	// IdentifierChange summarises a pending identifier change (Management API), as the API
	// sends it. Nil when there is none.
	IdentifierChange map[string]any `json:"identifier_change,omitempty"`
	Name             *string        `json:"name"`
	Country          string         `json:"country"`
	Status           string         `json:"status"`
	Labels           Labels         `json:"labels"`
	CreatedAt        string         `json:"created_at"`
	LastSignInAt     *string        `json:"last_sign_in_at"`
	// Profile holds the values of the application's user fields (username, phone, custom
	// fields...). Nil when the user has none.
	Profile map[string]any `json:"profile,omitempty"`
}

// EmailAddress returns the user's primary email address, or "" when they have none.
func (u User) EmailAddress() string {
	if u.Email == nil {
		return ""
	}
	return *u.Email
}

// Identifier kinds.
const (
	IdentifierEmail    = "email"
	IdentifierPhone    = "phone"
	IdentifierUsername = "username"
)

// Identifier is one sign-in identifier of a user: an email address, a phone number (E.164) or
// a username.
type Identifier struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"` // IdentifierEmail, IdentifierPhone or IdentifierUsername
	Value string `json:"value"`
	// Verified is true once the value was proven with a code (always true for a username).
	Verified   bool    `json:"verified"`
	VerifiedAt *string `json:"verified_at,omitempty"`
	// Primary is true for the value of its kind that Email / Phone / Username show.
	Primary bool `json:"primary"`
	// Source is "user", "owner", "social", "import" or "guest".
	Source string `json:"source"`
	// State is "active", "pending" (an unverified value given at sign-up, held for 24 hours)
	// or "quarantined".
	State     string `json:"state"`
	CreatedAt string `json:"created_at,omitempty"`
}

// TokenPair is the access/refresh token pair returned by sign-in, sign-up verification and
// refresh.
//
// A pair whose Status is "requirements" is restricted: the user still owes something
// (Requirements, Details) and RequirementsToken (the same as AccessToken) is accepted only to
// meet it. The SDK never stores such a pair as a session.
type TokenPair struct {
	SessionID    string `json:"session_id"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	// Status is "requirements" on a restricted pair, else "".
	Status            string              `json:"status,omitempty"`
	Requirements      []string            `json:"requirements,omitempty"`
	Details           *RequirementDetails `json:"details,omitempty"`
	RequirementsToken string              `json:"requirements_token,omitempty"`
}

// Restricted reports whether the pair is a restricted (requirements) pair.
func (t TokenPair) Restricted() bool {
	return t.Status == "requirements" || t.RequirementsToken != "" || len(t.Requirements) > 0
}

// Requirement values of SignInResult.Requirements.
const (
	// RequirementDataRequired: a required user field or identifier is missing
	// (RequirementDetails.Fields, RequirementDetails.Identifiers).
	RequirementDataRequired = "data_required"
	// RequirementMFASetupRequired: the application or a label requires a second factor and
	// the user has none.
	RequirementMFASetupRequired = "mfa_setup_required"
	// RequirementVerificationRequired: a required email or phone (or the value the user
	// signed in with) is not verified yet (RequirementDetails.Verify).
	RequirementVerificationRequired = "verification_required"
)

// RequirementDetails says what the requirement forms need to ask.
type RequirementDetails struct {
	// Fields are the keys of the required user fields that are missing ("name", custom keys).
	Fields []string `json:"fields"`
	// Identifiers are the kinds of the required identifiers that are missing ("email",
	// "phone", "username").
	Identifiers []string `json:"identifiers"`
	// Verify are the values a code was (or must be) sent to.
	Verify []RequirementVerify `json:"verify"`
}

// RequirementVerify is a value of the user that must be verified with a code.
type RequirementVerify struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// Session is a TokenPair plus the signed-in User, as returned by sign-in and sign-up
// verification.
type Session struct {
	User User `json:"user"`
	TokenPair
}

// Field modes. The server also accepts "on" as an alias of "optional"; the SDK reads it as
// FieldOptional.
const (
	FieldOff      = "off"
	FieldOptional = "optional"
	FieldRequired = "required"
)

// NormalizeFieldMode returns mode with the "on" alias read as "optional".
func NormalizeFieldMode(mode string) string {
	if mode == "on" {
		return FieldOptional
	}
	return mode
}

// FieldRule says whether a built-in user field (name, email, phone, username, ...) is shown at
// sign-up.
type FieldRule struct {
	Mode     string `json:"mode"` // "off", "optional" or "required" ("on" is read as "optional")
	Editable bool   `json:"editable"`
}

// UnmarshalJSON reads the "on" alias of Mode as "optional".
func (r *FieldRule) UnmarshalJSON(data []byte) error {
	type plain FieldRule
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*r = FieldRule(p)
	r.Mode = NormalizeFieldMode(r.Mode)
	return nil
}

// CustomField is an application-defined user field.
type CustomField struct {
	Key      string   `json:"key"`
	Label    string   `json:"label"`
	Type     string   `json:"type"` // "text", "number", "date", "boolean", "select" or "url"
	Mode     string   `json:"mode"` // "off", "optional" or "required" ("on" is read as "optional")
	Editable bool     `json:"editable"`
	Options  []string `json:"options,omitempty"`
	// OffSince is when the field was turned off (RFC 3339), or nil. A custom field can be
	// deleted only after it has been off for 30 days.
	OffSince *string `json:"off_since,omitempty"`
}

// UnmarshalJSON reads the "on" alias of Mode as "optional".
func (f *CustomField) UnmarshalJSON(data []byte) error {
	type plain CustomField
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*f = CustomField(p)
	f.Mode = NormalizeFieldMode(f.Mode)
	return nil
}

// AppIdentifiers says which identifiers the application takes (GetAppConfig).
type AppIdentifiers struct {
	// Email, Phone and Username are each "off", "optional" or "required".
	Email    string `json:"email"`
	Phone    string `json:"phone"`
	Username string `json:"username"`
	// Guest: SignUpAsGuest is on.
	Guest bool `json:"guest"`
	// DefaultCallingCode is the calling code (digits, e.g. "90") a national number typed in
	// the sign-in box gets, or nil.
	DefaultCallingCode *string `json:"default_calling_code"`
}

// UnmarshalJSON reads the "on" alias of each mode as "optional".
func (a *AppIdentifiers) UnmarshalJSON(data []byte) error {
	type plain AppIdentifiers
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*a = AppIdentifiers(p)
	a.Email = NormalizeFieldMode(a.Email)
	a.Phone = NormalizeFieldMode(a.Phone)
	a.Username = NormalizeFieldMode(a.Username)
	return nil
}

// AppConfig is the public configuration of an application, as returned by GetAppConfig.
type AppConfig struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Region string `json:"region"`
	SignIn struct {
		Password  bool `json:"password"`
		EmailCode bool `json:"email_code"`
		MagicLink bool `json:"magic_link,omitempty"`
		// Username (since contract 0.11): password sign-in also takes the username as
		// SignInInput.Identifier; show "Email or username" on the form.
		Username bool `json:"username,omitempty"`
		// SMS: sign-in with a code texted to the phone is on.
		SMS bool `json:"sms,omitempty"`
	} `json:"sign_in"`
	// Identifiers says which identifiers sign-up takes, whether guests are on and the calling
	// code of the sign-in box. Nil on older servers.
	Identifiers *AppIdentifiers `json:"identifiers,omitempty"`
	// SignUp.Mode is "public" or "invitation_only" (hide the sign-up form; people join with
	// AcceptInvitation). Nil on older servers.
	SignUp *struct {
		Mode string `json:"mode"`
	} `json:"sign_up,omitempty"`
	// PasswordReset.Method is "code" or "link" (StartPasswordReset emails a link to your reset
	// page). Nil on older servers.
	PasswordReset *struct {
		Method string `json:"method"`
	} `json:"password_reset,omitempty"`
	// Passkeys says whether passkeys are on. Nil on older servers.
	Passkeys *struct {
		Enabled bool   `json:"enabled"`
		RPID    string `json:"rp_id,omitempty"`
	} `json:"passkeys,omitempty"`
	Providers struct {
		Google struct {
			Enabled bool `json:"enabled"`
		} `json:"google"`
		Microsoft ProviderState `json:"microsoft,omitempty"`
		GitHub    ProviderState `json:"github,omitempty"`
		Apple     ProviderState `json:"apple,omitempty"`
	} `json:"providers"`
	UserFields struct {
		Fields map[string]FieldRule `json:"fields"`
		Custom []CustomField        `json:"custom"`
	} `json:"user_fields"`
	CountryRestriction CountryRestriction `json:"country_restriction"`
	// Regions says where users are stored: the host of each region and the country -> region
	// map. Nil on older servers.
	Regions *AppRegions `json:"regions,omitempty"`
}

// AppRegions is where an application's users are stored. Each user lives in the region of
// their country (Countries, else Default).
type AppRegions struct {
	Hosts     map[string]string `json:"hosts"`     // region -> host, e.g. "TR" -> "https://tr.auth.foxlogin.app"
	Countries map[string]string `json:"countries"` // country -> region, e.g. "TR" -> "TR"
	Default   string            `json:"default"`   // region of every other country, e.g. "EU"
}

// ProviderState says whether a social login provider is on for an application.
type ProviderState struct {
	Enabled bool `json:"enabled"`
}

// Passkey is a WebAuthn passkey of a user.
type Passkey struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// BackedUp is true when the passkey's provider syncs it to the user's other devices.
	BackedUp   bool    `json:"backed_up"`
	CreatedAt  string  `json:"created_at"`
	LastUsedAt *string `json:"last_used_at"`
}

// InvitationInfo is what an invited person sees before accepting (Client.LookupInvitation).
type InvitationInfo struct {
	Status      string `json:"status"` // "pending"
	Application struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"application"`
	Email       string         `json:"email"`
	Country     string         `json:"country"`
	Name        *string        `json:"name"`
	Profile     map[string]any `json:"profile"`
	InviterName *string        `json:"inviter_name"`
	Labels      Labels         `json:"labels"`
	RedirectURL *string        `json:"redirect_url"`
	ExpiresAt   string         `json:"expires_at"`
	// Password.Allowed: password sign-in is on. Password.Required: the account needs one.
	Password struct {
		Allowed  bool `json:"allowed"`
		Required bool `json:"required"`
	} `json:"password"`
	UserFields struct {
		Fields map[string]FieldRule `json:"fields"`
		Custom []CustomField        `json:"custom"`
	} `json:"user_fields"`
}

// UserInvitation is an invitation for a person to become a user of an application
// (management API).
type UserInvitation struct {
	ID          string         `json:"id"`
	Region      string         `json:"region"`
	Email       string         `json:"email"`
	Country     string         `json:"country"`
	Name        *string        `json:"name"`
	Labels      Labels         `json:"labels"`
	Profile     map[string]any `json:"profile"`
	RedirectURL *string        `json:"redirect_url"`
	InviterName *string        `json:"inviter_name"`
	InvitedBy   *string        `json:"invited_by"`
	Status      string         `json:"status"` // "pending", "accepted", "revoked" or "expired"
	CreatedAt   string         `json:"created_at"`
	ExpiresAt   string         `json:"expires_at"`
	SentAt      *string        `json:"sent_at"`
	SendCount   int            `json:"send_count"`
	AcceptedAt  *string        `json:"accepted_at"`
	RevokedAt   *string        `json:"revoked_at"`
	UserID      *string        `json:"user_id"`
}

// Provider is a social login provider of an application (management API). Secrets are never
// returned.
type Provider struct {
	Provider    string  `json:"provider"` // "google", "microsoft", "github" or "apple"
	Enabled     bool    `json:"enabled"`
	Mode        string  `json:"mode"` // "platform" or "custom"
	ClientID    *string `json:"client_id"`
	SecretSet   bool    `json:"secret_set"`
	TeamID      *string `json:"team_id,omitempty"`
	KeyID       *string `json:"key_id,omitempty"`
	Status      string  `json:"status"` // "ready" or "not_configured"
	RedirectURL *string `json:"redirect_url"`
	ShownName   *string `json:"shown_name"`
}

// SignUpResult is the result of a call that sends something and reveals nothing else:
// {Status: "verification_sent"}, {Status: "code_sent"}, {Status: "link_sent"}, ...
type SignUpResult struct {
	Status string `json:"status"`
	// Channel is where a sign-up code went: "email" or "phone" (SignUp, StartSignUp). Empty
	// on other calls and older servers.
	Channel string `json:"channel,omitempty"`
	// SignIn is set when the call signed in at once instead of sending a code (SignUp with
	// only a username); Status is then SignIn.Status.
	SignIn *SignInResult `json:"-"`
}

// SignInResult is the result of a sign-in-shaped call (SignIn, VerifySignUp, SignInWithCode,
// ConfirmPasswordReset, SMS sign-in, the social calls). Status is one of:
//
//   - "signed_in": User is set and the session is stored.
//   - "mfa_required": the account has two-factor authentication on (MFARequired true, MFAToken
//     set, nothing stored). Ask for the 6-digit (or recovery) code, then call VerifyMfa.
//   - "mfa_setup_required": the application requires 2FA and this user has none yet
//     (MFASetupRequired true, MFAToken set, nothing stored). Show the QR code from
//     mfa.SetupTotp with MFAToken, then mfa.EnableTotp with the same MFAToken signs in.
//   - "requirements": the password (or code) was right but the user still owes something
//     before a full session: Requirements ("data_required", "verification_required",
//     "mfa_setup_required") and RequirementDetails. Nothing is stored as a session; the
//     client keeps RequirementsToken (see FoxLoginFrontend.PendingRequirements) for
//     GetProfile / UpdateProfile, identifier changes and CompleteRequirements.
type SignInResult struct {
	Status           string
	User             *User
	MFARequired      bool
	MFASetupRequired bool
	MFAToken         string
	// Factors lists the second factors the user can use ("totp", "sms", "passkey") when the
	// server sends them with mfa_required / mfa_setup_required. Nil otherwise.
	Factors []string
	// Requirements, RequirementDetails, RequirementsToken, RequirementsUser and ExpiresIn
	// are set when Status is "requirements". ExpiresIn is the lifetime of
	// RequirementsToken in seconds.
	Requirements       []string
	RequirementDetails *RequirementDetails
	RequirementsToken  string
	RequirementsUser   *User
	ExpiresIn          int64
}

// RedirectResult is the result of handling a sign-in return page (social.HandleRedirect,
// magiclink.HandleRedirect, foxlogin.Client.HandleRedirect). Status is one of:
//
//   - "signed_in", "mfa_required", "mfa_setup_required": the code was exchanged; SignIn holds
//     the result (see SignInResult).
//   - "country_required": a new user; ask for their country, then call
//     social.CompleteGoogleSignUp with Ticket.
//   - "profile_required": a new user and the application requires fields Google does not give
//     (Fields, e.g. ["username", "phone"]). Ask for them, and for the country when Country is
//     empty, then call social.CompleteGoogleSignUp with Ticket and Profile.
type RedirectResult struct {
	Status string
	SignIn *SignInResult
	Ticket string
	// Fields are the required fields to ask for (profile_required).
	Fields []string
	// Country is the country the redirect carried (fox_country), or "" when there was none.
	Country string
}

// CountryRestriction limits which countries may sign up to an application.
type CountryRestriction struct {
	Mode      string   `json:"mode"` // "all" or "only_listed"
	Countries []string `json:"countries"`
}
