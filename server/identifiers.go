package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/METANETSOFT/foxlogin-go/internal/core"
)

// IdentifierWriteResult is the answer of the owner identifier calls. Usually User and/or
// Identifiers (or Identifier) are set. When the key belongs to a dashboard Support member the
// change is not made: Status is "approval_requested" and Request describes the approval
// request an owner or admin must approve.
type IdentifierWriteResult struct {
	Status      string         `json:"status,omitempty"`
	Request     map[string]any `json:"request,omitempty"`
	User        *User          `json:"user,omitempty"`
	Identifier  *Identifier    `json:"identifier,omitempty"`
	Identifiers []Identifier   `json:"identifiers,omitempty"`
}

// ApprovalRequested reports whether the call created an approval request instead of making
// the change (HTTP 202).
func (r *IdentifierWriteResult) ApprovalRequested() bool {
	return r != nil && r.Status == "approval_requested"
}

// UnmarshalJSON reads {"status", "request", "user", "identifiers"}, a bare identifier, or a
// bare user.
func (r *IdentifierWriteResult) UnmarshalJSON(data []byte) error {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(data, &probe); err != nil {
		return err
	}
	_, wrapped := probe["user"]
	_, hasIdentifier := probe["identifier"]
	_, hasIdentifiers := probe["identifiers"]
	_, hasID := probe["id"]
	if hasID && !wrapped && !hasIdentifier {
		// A bare object: an identifier (it has a kind) or a user.
		if _, ok := probe["kind"]; ok {
			var id Identifier
			if err := json.Unmarshal(data, &id); err != nil {
				return err
			}
			*r = IdentifierWriteResult{Identifier: &id}
			return nil
		}
		var u User
		if err := json.Unmarshal(data, &u); err != nil {
			return err
		}
		*r = IdentifierWriteResult{User: &u}
		if hasIdentifiers {
			r.Identifiers = u.Identifiers
		}
		return nil
	}
	type plain IdentifierWriteResult
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*r = IdentifierWriteResult(p)
	return nil
}

// UserIdentifiers is the answer of UsersService.ListIdentifiers.
type UserIdentifiers struct {
	Identifiers []Identifier
	// Frozen is true while the user's identifier changes are frozen after a dispute.
	Frozen bool
}

func userPath(appID, userID string) string {
	return appPath(appID) + "/users/" + url.PathEscape(userID)
}

// ListIdentifiers lists a user's identifiers
// (GET /v1/applications/{appId}/users/{userId}/identifiers).
func (s UsersService) ListIdentifiers(ctx context.Context, appID, userID string) (*UserIdentifiers, error) {
	var out struct {
		Data        []Identifier `json:"data"`
		Identifiers []Identifier `json:"identifiers"`
		Frozen      bool         `json:"frozen"`
	}
	if err := s.c.call(ctx, http.MethodGet, userPath(appID, userID)+"/identifiers", nil, &out); err != nil {
		return nil, err
	}
	list := out.Identifiers
	if list == nil {
		list = out.Data
	}
	if list == nil {
		list = []Identifier{}
	}
	return &UserIdentifiers{Identifiers: list, Frozen: out.Frozen}, nil
}

// AddIdentifierInput is the payload for UsersService.AddIdentifier.
type AddIdentifierInput struct {
	// Kind is IdentifierEmail, IdentifierPhone or IdentifierUsername.
	Kind  string
	Value string
	// Verified marks the value verified; owner-set values start unverified otherwise.
	Verified *bool
	// Primary makes it the primary value of its kind.
	Primary *bool
}

// AddIdentifier adds an identifier to a user
// (POST /v1/applications/{appId}/users/{userId}/identifiers). The user's channels are told
// first; the change is audit-logged. Errors: 409 identifier_taken, 402 plan_limit, 423
// identifiers_frozen, 400 invalid_email / invalid_phone / invalid_username. A Support member's
// key gets an approval request (IdentifierWriteResult.ApprovalRequested).
func (s UsersService) AddIdentifier(ctx context.Context, appID, userID string, in AddIdentifierInput) (*IdentifierWriteResult, error) {
	body := map[string]any{"kind": in.Kind, "value": in.Value}
	if in.Verified != nil {
		body["verified"] = *in.Verified
	}
	if in.Primary != nil {
		body["primary"] = *in.Primary
	}
	return s.identifierWrite(ctx, http.MethodPost, userPath(appID, userID)+"/identifiers", body)
}

// UpdateIdentifierInput is the payload for UsersService.UpdateIdentifier. Empty / nil fields
// are left as they are.
type UpdateIdentifierInput struct {
	Value    string
	Verified *bool
	Primary  *bool
}

// UpdateIdentifier changes one identifier of a user
// (PATCH /v1/applications/{appId}/users/{userId}/identifiers/{identifierId}).
func (s UsersService) UpdateIdentifier(ctx context.Context, appID, userID, identifierID string, in UpdateIdentifierInput) (*IdentifierWriteResult, error) {
	body := map[string]any{}
	core.SetIf(body, "value", in.Value)
	if in.Verified != nil {
		body["verified"] = *in.Verified
	}
	if in.Primary != nil {
		body["primary"] = *in.Primary
	}
	return s.identifierWrite(ctx, http.MethodPatch, userPath(appID, userID)+"/identifiers/"+url.PathEscape(identifierID), body)
}

// DeleteIdentifier removes one identifier of a user
// (DELETE /v1/applications/{appId}/users/{userId}/identifiers/{identifierId}). Errors: 409
// last_identifier, 409 required_identifier.
func (s UsersService) DeleteIdentifier(ctx context.Context, appID, userID, identifierID string) (*IdentifierWriteResult, error) {
	return s.identifierWrite(ctx, http.MethodDelete, userPath(appID, userID)+"/identifiers/"+url.PathEscape(identifierID), nil)
}

// Unfreeze lifts the freeze a dispute put on a user's identifier changes
// (POST /v1/applications/{appId}/users/{userId}/unfreeze).
func (s UsersService) Unfreeze(ctx context.Context, appID, userID string) (*IdentifierWriteResult, error) {
	return s.identifierWrite(ctx, http.MethodPost, userPath(appID, userID)+"/unfreeze", nil)
}

func (s UsersService) identifierWrite(ctx context.Context, method, path string, body any) (*IdentifierWriteResult, error) {
	var out IdentifierWriteResult
	if err := s.c.call(ctx, method, path, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// LinksService is FoxLoginServer.Links: checks of the links Fox Login mails (magic links,
// password reset, verification, invitation and dispute links).
type LinksService struct{ c *FoxLoginServer }

// VerifyLinkOptions are the optional expectations of LinksService.Verify.
type VerifyLinkOptions struct {
	// ExpectEmail: the link must still point at this email address.
	ExpectEmail string
	// ExpectUserID: the link must belong to this user.
	ExpectUserID string
}

// LinkIdentifier is the value a link is bound to. The API may send it as an object or as the
// value alone (Value is then set and Kind is empty).
type LinkIdentifier struct {
	ID    string `json:"id,omitempty"`
	Kind  string `json:"kind,omitempty"`
	Value string `json:"value,omitempty"`
}

// UnmarshalJSON reads an object or a string.
func (l *LinkIdentifier) UnmarshalJSON(data []byte) error {
	var s string
	if json.Unmarshal(data, &s) == nil {
		*l = LinkIdentifier{Value: s}
		return nil
	}
	type plain LinkIdentifier
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	*l = LinkIdentifier(p)
	return nil
}

// LinkVerification is the answer of LinksService.Verify.
type LinkVerification struct {
	Valid      bool            `json:"valid"`
	UserID     string          `json:"user_id"`
	Identifier *LinkIdentifier `json:"identifier"`
}

// Verify checks that a link token still points at the same value of the same user
// (POST /v1/links/verify, secret key only). A link sent to a value the account no longer has,
// or of a deleted user, is an *Error with Status 410 and code link_stale.
func (s LinksService) Verify(ctx context.Context, token string, opts VerifyLinkOptions) (*LinkVerification, error) {
	body := map[string]any{"token": token}
	core.SetIf(body, "expect_email", opts.ExpectEmail)
	core.SetIf(body, "expect_user_id", opts.ExpectUserID)
	var out LinkVerification
	if err := s.c.call(ctx, http.MethodPost, "/links/verify", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
