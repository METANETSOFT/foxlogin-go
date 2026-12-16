package frontend

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/METANETSOFT/foxlogin-go/internal/core"
)

// The signed-in user's own sign-in identifiers: list them, add / change / delete one through
// a change with steps, make one primary, and dispute a change made by someone else. While a
// sign-in has requirements (status "requirements") the calls use its requirements token, so a
// user can add or verify what they owe.

// IdentifierFactors says which strong factors the user has enrolled. Adding, changing or
// deleting an identifier needs one of them (else 403 strong_factor_required), except adding
// the first email or phone to an account that has none.
type IdentifierFactors struct {
	TOTP          bool `json:"totp"`
	Passkey       bool `json:"passkey"`
	RecoveryCodes bool `json:"recovery_codes"`
}

// IdentifierList is the answer of ListIdentifiers.
type IdentifierList struct {
	Identifiers []Identifier      `json:"identifiers"`
	Factors     IdentifierFactors `json:"factors"`
	// Frozen is true while identifier changes are frozen after a dispute (423
	// identifiers_frozen).
	Frozen bool `json:"frozen"`
}

// ListIdentifiers returns the signed-in user's identifiers, their strong factors and whether
// changes are frozen (GET /v1/client/identifiers).
func (c *FoxLoginFrontend) ListIdentifiers(ctx context.Context) (*IdentifierList, error) {
	var out IdentifierList
	if err := c.authedOrRequirements(ctx, http.MethodGet, "/v1/client/identifiers", nil, &out); err != nil {
		return nil, err
	}
	if out.Identifiers == nil {
		out.Identifiers = []Identifier{}
	}
	return &out, nil
}

// Identifier change actions (StartIdentifierChangeInput.Action).
const (
	IdentifierActionAdd    = "add"
	IdentifierActionChange = "change"
	IdentifierActionDelete = "delete"
)

// Steps of an identifier change (IdentifierChangeStep.Step).
const (
	// StepOldCode is legacy: only changes started before 2026-12-15 carry it (a code sent to
	// the old value); the server no longer creates it. SubmitOldCode.
	StepOldCode = "old_code"
	// StepFactor: an authenticator app code, a recovery code or a passkey; SubmitFactor.
	StepFactor = "factor"
	// StepNewCode: the code sent to the new value (email, phone) once the factor is done;
	// ConfirmIdentifierChange.
	StepNewCode = "new_code"
)

// IdentifierChangeStep is one step of an identifier change.
type IdentifierChangeStep struct {
	Step string `json:"step"`
	Done bool   `json:"done"`
}

// IdentifierChange is an identifier change in progress.
type IdentifierChange struct {
	ID     string                 `json:"id"`
	Action string                 `json:"action"`
	Kind   string                 `json:"kind"`
	Steps  []IdentifierChangeStep `json:"steps"`
	// Factors are the strong factors the factor step takes ("totp", "passkey",
	// "recovery_code").
	Factors   []string `json:"factors"`
	ExpiresAt string   `json:"expires_at"`
}

// StepDone reports whether a step is done (true also when the change has no such step).
func (ch *IdentifierChange) StepDone(step string) bool {
	for _, s := range ch.Steps {
		if s.Step == step {
			return s.Done
		}
	}
	return true
}

// StartIdentifierChangeInput is the payload for StartIdentifierChange.
type StartIdentifierChangeInput struct {
	// Action is IdentifierActionAdd, IdentifierActionChange or IdentifierActionDelete.
	Action string
	// Kind is IdentifierEmail, IdentifierPhone or IdentifierUsername.
	Kind string
	// IdentifierID is the identifier to change or delete.
	IdentifierID string
	// Value is the new value (add, change).
	Value string
}

// StartIdentifierChange starts adding, changing or deleting one of the signed-in user's
// identifiers (POST /v1/client/identifiers/changes). The answer lists the steps: factor then
// new_code for an email or phone add/change, factor only for a delete or a username. Nothing is
// sent to the old value. Errors: 403 strong_factor_required (enable
// an authenticator app or a passkey first), 423 identifiers_frozen, 409 last_identifier /
// required_identifier / identifier_taken, 402 plan_limit, 400 invalid_email / invalid_phone /
// invalid_username.
func (c *FoxLoginFrontend) StartIdentifierChange(ctx context.Context, in StartIdentifierChangeInput) (*IdentifierChange, error) {
	body := map[string]any{"action": in.Action, "kind": in.Kind}
	core.SetIf(body, "identifier_id", in.IdentifierID)
	core.SetIf(body, "value", in.Value)
	return c.changeCall(ctx, http.MethodPost, "/v1/client/identifiers/changes", body)
}

func changePath(changeID, suffix string) string {
	return "/v1/client/identifiers/changes/" + url.PathEscape(changeID) + suffix
}

// changeCall performs a change call and reads the change it answers with ({"change": {...}}
// or the change itself). It returns nil without an error when the answer carries none.
func (c *FoxLoginFrontend) changeCall(ctx context.Context, method, path string, body any) (*IdentifierChange, error) {
	var raw json.RawMessage
	if err := c.authedOrRequirements(ctx, method, path, body, &raw); err != nil {
		return nil, err
	}
	return changeOf(raw), nil
}

func changeOf(raw json.RawMessage) *IdentifierChange {
	if len(raw) == 0 {
		return nil
	}
	var wrapped struct {
		Change *IdentifierChange `json:"change"`
	}
	if json.Unmarshal(raw, &wrapped) == nil && wrapped.Change != nil {
		return wrapped.Change
	}
	var flat IdentifierChange
	if json.Unmarshal(raw, &flat) == nil && flat.ID != "" {
		return &flat
	}
	return nil
}

// SubmitOldCode sends the code that went to the old value (legacy step old_code). It returns
// the change with its steps.
//
// Deprecated: the server no longer creates the old_code step; only changes started before
// 2026-12-15 carry one. New changes run factor then new_code.
func (c *FoxLoginFrontend) SubmitOldCode(ctx context.Context, changeID, code string) (*IdentifierChange, error) {
	return c.changeCall(ctx, http.MethodPost, changePath(changeID, "/old_code"), map[string]any{"code": code})
}

// ChangePasskeyOptions are the passkey request options for the factor step of a change.
type ChangePasskeyOptions struct {
	// PasskeyToken is sent back with the browser's answer in SubmitFactor.
	PasskeyToken string `json:"passkey_token"`
	// Options is the JSON object for the browser: {"publicKey": {...}}.
	Options json.RawMessage `json:"options"`
}

// PasskeyOptionsForChange returns the options to sign the factor step of a change with a
// passkey (POST /v1/client/identifiers/changes/{id}/passkey/options).
func (c *FoxLoginFrontend) PasskeyOptionsForChange(ctx context.Context, changeID string) (*ChangePasskeyOptions, error) {
	var out ChangePasskeyOptions
	if err := c.authedOrRequirements(ctx, http.MethodPost, changePath(changeID, "/passkey/options"), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// StrongFactorInput is a strong factor: set one of TOTP, RecoveryCode, or PasskeyToken with
// Credential (the browser's answer). SMS and email codes are never accepted.
type StrongFactorInput struct {
	TOTP         string
	RecoveryCode string
	PasskeyToken string
	Credential   any
}

func (f StrongFactorInput) body() map[string]any {
	body := map[string]any{}
	core.SetIf(body, "totp", f.TOTP)
	core.SetIf(body, "recovery_code", f.RecoveryCode)
	if f.PasskeyToken != "" {
		body["passkey_token"] = f.PasskeyToken
		body["credential"] = f.Credential
	}
	return body
}

// SubmitFactor passes the factor step of a change with a strong factor. When the factor is done
// and the change has a new_code step, Fox Login sends the code to the new value.
func (c *FoxLoginFrontend) SubmitFactor(ctx context.Context, changeID string, factor StrongFactorInput) (*IdentifierChange, error) {
	return c.changeCall(ctx, http.MethodPost, changePath(changeID, "/factor"), factor.body())
}

// IdentifiersUpdate is the user and their identifiers after a change.
type IdentifiersUpdate struct {
	User        *User        `json:"user"`
	Identifiers []Identifier `json:"identifiers"`
}

// ConfirmIdentifierChange applies a change: with the code sent to the new value (an empty code
// for steps that need none, such as deleting or a username change). It returns the user and
// their identifiers, and updates the stored user.
func (c *FoxLoginFrontend) ConfirmIdentifierChange(ctx context.Context, changeID, code string) (*IdentifiersUpdate, error) {
	body := map[string]any{}
	core.SetIf(body, "code", code)
	return c.identifiersUpdate(ctx, changePath(changeID, "/confirm"), body)
}

func (c *FoxLoginFrontend) identifiersUpdate(ctx context.Context, path string, body any) (*IdentifiersUpdate, error) {
	var out IdentifiersUpdate
	if err := c.authedOrRequirements(ctx, http.MethodPost, path, body, &out); err != nil {
		return nil, err
	}
	if out.User != nil {
		if c.State().SignedIn {
			if err := c.updateStoredUser(ctx, *out.User); err != nil {
				return nil, err
			}
		} else {
			c.updatePendingUser(*out.User)
		}
	}
	return &out, nil
}

// ResendIdentifierChangeCode sends the code of the current step of a change again.
func (c *FoxLoginFrontend) ResendIdentifierChangeCode(ctx context.Context, changeID string) (*IdentifierChange, error) {
	return c.changeCall(ctx, http.MethodPost, changePath(changeID, "/resend"), nil)
}

// CancelIdentifierChange drops a change in progress.
func (c *FoxLoginFrontend) CancelIdentifierChange(ctx context.Context, changeID string) error {
	return c.authedOrRequirements(ctx, http.MethodDelete, changePath(changeID, ""), nil, nil)
}

// MakeIdentifierPrimary makes a verified identifier the primary one of its kind
// (POST /v1/client/identifiers/{id}/primary) and updates the stored user.
func (c *FoxLoginFrontend) MakeIdentifierPrimary(ctx context.Context, identifierID string) (*IdentifiersUpdate, error) {
	return c.identifiersUpdate(ctx, "/v1/client/identifiers/"+url.PathEscape(identifierID)+"/primary", nil)
}

// IdentifierDispute is the answer of DisputeIdentifierChange.
type IdentifierDispute struct {
	Status string `json:"status"`
	// ID is the dispute's id, for RestoreIdentifierDispute.
	ID string `json:"id"`
	// Frozen is true: the account's identifier changes are frozen.
	Frozen bool `json:"frozen"`
	// Raw is the answer as the API sent it.
	Raw map[string]any `json:"-"`
}

var anyTokenRegion = regexp.MustCompile(`^[a-z]+_([a-z]{2})_`)

// DisputeIdentifierChange reports a change the user did not make, with the token of the
// notice link sent to the old value (POST /v1/client/identifiers/dispute, no sign-in needed).
// It freezes the account's identifier changes; the user then signs in and calls
// RestoreIdentifierDispute. A link for a value the account no longer has answers 410
// link_stale.
func (c *FoxLoginFrontend) DisputeIdentifierChange(ctx context.Context, token string) (*IdentifierDispute, error) {
	host := c.entryHost(ctx)
	if m := anyTokenRegion.FindStringSubmatch(token); m != nil {
		host = c.hostOf(ctx, strings.ToUpper(m[1]))
	}
	var raw map[string]any
	if err := c.postTo(ctx, host, "/v1/client/identifiers/dispute", map[string]any{"token": token}, &raw); err != nil {
		return nil, err
	}
	out := &IdentifierDispute{Raw: raw}
	out.Status, _ = raw["status"].(string)
	out.Frozen, _ = raw["frozen"].(bool)
	out.ID, _ = raw["id"].(string)
	if id, ok := raw["dispute_id"].(string); ok && out.ID == "" {
		out.ID = id
	}
	if d, ok := raw["dispute"].(map[string]any); ok && out.ID == "" {
		out.ID, _ = d["id"].(string)
	}
	return out, nil
}

// RestoreIdentifierDispute puts the old value back and unfreezes the account, with a strong
// factor the user enrolled before the disputed change (signed in).
func (c *FoxLoginFrontend) RestoreIdentifierDispute(ctx context.Context, disputeID string, factor StrongFactorInput) (*IdentifiersUpdate, error) {
	return c.identifiersUpdate(ctx, "/v1/client/identifiers/disputes/"+url.PathEscape(disputeID)+"/restore", factor.body())
}
