package core

// User is a Fox Login end user as returned by the client and admin APIs.
type User struct {
	ID            string  `json:"id"`
	Region        string  `json:"region"`
	Email         string  `json:"email"`
	EmailVerified bool    `json:"email_verified"`
	Name          *string `json:"name"`
	Country       string  `json:"country"`
	Status        string  `json:"status"`
	Labels        Labels  `json:"labels"`
	CreatedAt     string  `json:"created_at"`
	LastSignInAt  *string `json:"last_sign_in_at"`
	// Profile holds the values of the application's user fields (username, phone, custom
	// fields...). Nil when the user has none.
	Profile map[string]any `json:"profile,omitempty"`
}

// TokenPair is the access/refresh token pair returned by sign-in, sign-up verification and
// refresh.
type TokenPair struct {
	SessionID    string `json:"session_id"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
}

// Session is a TokenPair plus the signed-in User, as returned by sign-in and sign-up
// verification.
type Session struct {
	User User `json:"user"`
	TokenPair
}

// FieldRule says whether a built-in user field is shown at sign-up.
type FieldRule struct {
	Mode     string `json:"mode"` // "off", "optional" or "required"
	Editable bool   `json:"editable"`
}

// CustomField is an application-defined user field.
type CustomField struct {
	Key      string   `json:"key"`
	Label    string   `json:"label"`
	Type     string   `json:"type"` // "text", "number", "date", "boolean", "select" or "url"
	Mode     string   `json:"mode"` // "off", "optional" or "required"
	Editable bool     `json:"editable"`
	Options  []string `json:"options,omitempty"`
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
	} `json:"sign_in"`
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
type SignInResult struct {
	Status           string
	User             *User
	MFARequired      bool
	MFASetupRequired bool
	MFAToken         string
	// Factors lists the second factors the user can use ("totp", "sms", "passkey") when the
	// server sends them with mfa_required / mfa_setup_required. Nil otherwise.
	Factors []string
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
