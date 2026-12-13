package frontend

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/METANETSOFT/foxlogin-go/internal/core"
)

// pendingRequirements is a sign-in with status "requirements": a restricted session the user
// may only use to meet what it owes. It lives in memory, never in Storage, and the client
// stays signed out (State, GetToken) until CompleteRequirements returns a full session.
type pendingRequirements struct {
	user         User
	token        string
	refreshToken string
	sessionID    string
	host         string
	expiresAt    time.Time
	requirements []string
	details      *RequirementDetails
}

// PendingRequirements is what a sign-in with status "requirements" still owes (see
// FoxLoginFrontend.PendingRequirements).
type PendingRequirements struct {
	// User is the user who signed in.
	User User
	// Requirements are "data_required", "verification_required" and/or "mfa_setup_required".
	Requirements []string
	// Details say what the forms need: missing Fields and Identifiers, values to Verify.
	Details *RequirementDetails
	// Token is the restricted requirements token. GetProfile, UpdateProfile, the identifier
	// calls and CompleteRequirements use it by themselves while no one is signed in; every
	// other call and every server refuses it with 403 requirements_pending.
	Token string
	// ExpiresAt is when Token expires.
	ExpiresAt time.Time
}

func requirementsPending(reqs []string, details *RequirementDetails) *Error {
	d := map[string]any{"requirements": reqs}
	if details != nil {
		d["details"] = details
	}
	return &Error{Status: 403, Code: core.CodeRequirementsPending, Message: "This sign-in still has requirements to meet.", Details: d}
}

// keepRequirements keeps a restricted pair as the pending requirements (a stored session
// stays as it is) and returns the "requirements" result.
func (c *FoxLoginFrontend) keepRequirements(user User, t TokenPair, host string) *SignInResult {
	token := t.RequirementsToken
	if token == "" {
		token = t.AccessToken
	}
	p := &pendingRequirements{
		user:         user,
		token:        token,
		refreshToken: t.RefreshToken,
		sessionID:    t.SessionID,
		host:         host,
		expiresAt:    time.Now().Add(time.Duration(t.ExpiresIn) * time.Second),
		requirements: append([]string{}, t.Requirements...),
		details:      t.Details,
	}
	c.mu.Lock()
	c.pending = p
	c.mu.Unlock()
	u := user
	return &SignInResult{
		Status:             "requirements",
		Requirements:       append([]string{}, t.Requirements...),
		RequirementDetails: t.Details,
		RequirementsToken:  token,
		RequirementsUser:   &u,
		ExpiresIn:          t.ExpiresIn,
	}
}

// holdRequirements is save for a restricted pair: it is kept as the pending requirements, a
// stored session is cleared (a restricted token is never a signed-in user), and the answer
// is requirements_pending.
func (c *FoxLoginFrontend) holdRequirements(ctx context.Context, user User, t TokenPair, host string) error {
	if host == "" {
		c.mu.Lock()
		if c.session != nil {
			host = c.session.Host
		}
		c.mu.Unlock()
	}
	if host == "" {
		host = c.userHost(ctx, c.entryHost(ctx), user)
	}
	c.keepRequirements(user, t, host)
	c.mu.Lock()
	had := c.session != nil
	c.mu.Unlock()
	if had {
		if err := c.clear(ctx); err != nil {
			return err
		}
	}
	return requirementsPending(t.Requirements, t.Details)
}

// PendingRequirements returns what the last sign-in still owes when it ended with status
// "requirements", or nil. It is cleared by a full sign-in, by CompleteRequirements succeeding
// and by SignOut.
func (c *FoxLoginFrontend) PendingRequirements() *PendingRequirements {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.pending
	if p == nil {
		return nil
	}
	return &PendingRequirements{
		User:         p.user,
		Requirements: append([]string{}, p.requirements...),
		Details:      p.details,
		Token:        p.token,
		ExpiresAt:    p.expiresAt,
	}
}

// pendingToken returns the requirements token and its host, refreshing it first when it
// expires within 60 seconds (a refresh that owes nothing any more stores a full session).
func (c *FoxLoginFrontend) pendingToken(ctx context.Context) (token, host string, ok bool, err error) {
	c.mu.Lock()
	p := c.pending
	c.mu.Unlock()
	if p == nil {
		return "", "", false, nil
	}
	if time.Until(p.expiresAt) > 60*time.Second || p.refreshToken == "" {
		return p.token, p.host, true, nil
	}
	var t struct {
		User *User `json:"user"`
		TokenPair
	}
	if err := c.postTo(ctx, p.host, "/v1/client/token", map[string]any{"refresh_token": p.refreshToken}, &t); err != nil {
		return "", "", false, err
	}
	user := p.user
	if t.User != nil {
		user = *t.User
	}
	if !t.Restricted() {
		if err := c.save(ctx, user, t.TokenPair, p.host); err != nil {
			return "", "", false, err
		}
		return "", "", false, nil
	}
	c.keepRequirements(user, t.TokenPair, p.host)
	c.mu.Lock()
	p = c.pending
	c.mu.Unlock()
	return p.token, p.host, true, nil
}

// withRequirementsToken performs a call with the pending requirements token, when there is
// one. ok is false when there is none.
func (c *FoxLoginFrontend) withRequirementsToken(ctx context.Context, method, path string, body, out any) (ok bool, err error) {
	token, host, ok, err := c.pendingToken(ctx)
	if err != nil || !ok {
		return false, err
	}
	return true, c.send(ctx, method, host, path, map[string]string{
		"X-Fox-Publishable-Key": c.key,
		"Authorization":         "Bearer " + token,
	}, body, out)
}

// updatePendingUser keeps the user a requirements call returned.
func (c *FoxLoginFrontend) updatePendingUser(u User) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending != nil {
		c.pending.user = u
	}
}

// authedOrRequirements performs a call for the signed-in user, or, while no one is signed in,
// with the pending requirements token.
func (c *FoxLoginFrontend) authedOrRequirements(ctx context.Context, method, path string, body, out any) error {
	token, err := c.GetToken(ctx)
	if err != nil {
		return err
	}
	if token != "" {
		return c.authed(ctx, method, path, body, out)
	}
	ok, err := c.withRequirementsToken(ctx, method, path, body, out)
	if err != nil {
		return err
	}
	if !ok {
		return &Error{Status: 401, Code: "signed_out", Message: "Sign in first."}
	}
	return nil
}

// CompleteRequirements finishes a sign-in that ended with status "requirements", once the
// user has met them (filled in the fields with UpdateProfile, added or verified an identifier
// with the identifier calls): POST /v1/client/requirements/complete with the requirements
// token. It returns a SignInResult like SignIn: "signed_in" (the full session is stored),
// "mfa_setup_required", or "requirements" again with what is still owed (no error). It
// returns an *Error with code signed_out (Status 401) when there are no pending requirements.
func (c *FoxLoginFrontend) CompleteRequirements(ctx context.Context) (*SignInResult, error) {
	token, host, ok, err := c.pendingToken(ctx)
	if err != nil {
		return nil, err
	}
	if !ok {
		if s := c.State(); s.SignedIn {
			return &SignInResult{Status: "signed_in", User: s.User}, nil
		}
		return nil, &Error{Status: 401, Code: "signed_out", Message: "Sign in first."}
	}
	var resp signInResponse
	err = c.send(ctx, http.MethodPost, host, "/v1/client/requirements/complete", map[string]string{
		"X-Fox-Publishable-Key": c.key,
		"Authorization":         "Bearer " + token,
	}, nil, &resp)
	if err != nil {
		var fe *Error
		if errors.As(err, &fe) && fe.Code == core.CodeRequirementsPending {
			// Still owed: the server says what is left.
			c.mu.Lock()
			p := c.pending
			var res *SignInResult
			if p != nil {
				p.requirements = fe.Requirements()
				if d := detailsOf(fe.Details["details"]); d != nil {
					p.details = d
				}
				u := p.user
				res = &SignInResult{
					Status:             "requirements",
					Requirements:       append([]string{}, p.requirements...),
					RequirementDetails: p.details,
					RequirementsToken:  p.token,
					RequirementsUser:   &u,
					ExpiresIn:          int64(time.Until(p.expiresAt) / time.Second),
				}
			}
			c.mu.Unlock()
			if res != nil {
				return res, nil
			}
		}
		return nil, err
	}
	if resp.Status == "mfa_required" || resp.Status == "mfa_setup_required" {
		c.mu.Lock()
		c.pending = nil
		c.mu.Unlock()
	}
	return c.outcome(ctx, host, resp)
}

// detailsOf reads the details object of a requirements_pending error.
func detailsOf(v any) *RequirementDetails {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	strs := func(x any) []string {
		list, _ := x.([]any)
		out := []string{}
		for _, e := range list {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	d := &RequirementDetails{Fields: strs(m["fields"]), Identifiers: strs(m["identifiers"]), Verify: []RequirementVerify{}}
	list, _ := m["verify"].([]any)
	for _, e := range list {
		if o, ok := e.(map[string]any); ok {
			id, _ := o["id"].(string)
			kind, _ := o["kind"].(string)
			value, _ := o["value"].(string)
			d.Verify = append(d.Verify, RequirementVerify{ID: id, Kind: kind, Value: value})
		}
	}
	return d
}
