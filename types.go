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
