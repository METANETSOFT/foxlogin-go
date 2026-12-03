package foxlogin

// User is a Fox Login end user as returned by the client and admin APIs.
type User struct {
	ID            string            `json:"id"`
	Region        string            `json:"region"`
	Email         string            `json:"email"`
	EmailVerified bool              `json:"email_verified"`
	Name          *string           `json:"name"`
	Country       string            `json:"country"`
	Status        string            `json:"status"`
	Labels        map[string]string `json:"labels"`
	CreatedAt     string            `json:"created_at"`
	LastSignInAt  *string           `json:"last_sign_in_at"`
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
	} `json:"sign_in"`
	Providers struct {
		Google struct {
			Enabled bool `json:"enabled"`
		} `json:"google"`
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
