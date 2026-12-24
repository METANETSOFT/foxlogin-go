package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

// Error is returned (wrapped, where relevant) by every Fox Login SDK call that fails. Code is
// a stable machine-readable string meant for programs; Message is for people. Use errors.As to
// recover it from an error returned by this package.
type Error struct {
	// Status is the HTTP status code, or 0 for errors that never reached the server (e.g. a
	// network failure or a locally rejected publishable key).
	Status int
	// Code is a stable, machine-readable error code such as "invalid_token" or "rate_limited".
	Code string
	// Message is a human-readable description of the error.
	Message string
	// Retryable reports whether retrying the same request might succeed.
	Retryable bool
	// RetryAfter is the number of seconds to wait before retrying, from the Retry-After header,
	// or nil when the server did not send one.
	RetryAfter *int
	// Region is the region reported by the server, when it sent one.
	Region string
	// Details carries any extra structured data the server attached to the error (for example
	// details.user_id on a 409 email_exists).
	Details map[string]any
}

// Error implements the error interface.
func (e *Error) Error() string {
	if e.Code == "" {
		return e.Message
	}
	return fmt.Sprintf("foxlogin: %s (%s)", e.Message, e.Code)
}

// errorEnvelope mirrors the wire format: {"error": {"code", "message", "region", "retryable",
// "details"}}.
type errorEnvelope struct {
	Error struct {
		Code      string         `json:"code"`
		Message   string         `json:"message"`
		Region    string         `json:"region"`
		Retryable bool           `json:"retryable"`
		Details   map[string]any `json:"details"`
	} `json:"error"`
}

// DoRequest performs a JSON HTTP request and decodes the response into out (which may be nil
// for calls with no response body, such as sign-out). It is shared by the client and admin
// parts of the SDK.
func DoRequest(ctx context.Context, client *http.Client, method, url string, headers map[string]string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return &Error{Status: 0, Code: "invalid_request", Message: fmt.Sprintf("could not encode request body: %v", err)}
		}
		reader = bytes.NewReader(buf)
	}

	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return &Error{Status: 0, Code: "invalid_request", Message: fmt.Sprintf("could not build request: %v", err)}
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	res, err := client.Do(req)
	if err != nil {
		return &Error{Status: 0, Code: "network_error", Message: fmt.Sprintf("could not reach Fox Login: %v", err), Retryable: true}
	}
	defer res.Body.Close()

	data, err := io.ReadAll(res.Body)
	if err != nil {
		return &Error{Status: 0, Code: "network_error", Message: fmt.Sprintf("could not read response: %v", err), Retryable: true}
	}

	if res.StatusCode == http.StatusNoContent || len(data) == 0 {
		if res.StatusCode >= 200 && res.StatusCode < 300 {
			return nil
		}
	}

	if res.StatusCode < 200 || res.StatusCode >= 300 {
		var env errorEnvelope
		_ = json.Unmarshal(data, &env)

		code := env.Error.Code
		if code == "" {
			code = "http_error"
		}
		message := env.Error.Message
		if message == "" {
			message = fmt.Sprintf("HTTP %d", res.StatusCode)
		}

		var retryAfter *int
		if h := res.Header.Get("Retry-After"); h != "" {
			var seconds int
			if _, scanErr := fmt.Sscanf(h, "%d", &seconds); scanErr == nil {
				retryAfter = &seconds
			}
		}

		return &Error{
			Status:     res.StatusCode,
			Code:       code,
			Message:    message,
			Retryable:  env.Error.Retryable || res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500,
			RetryAfter: retryAfter,
			Region:     env.Error.Region,
			Details:    env.Error.Details,
		}
	}

	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return &Error{Status: 0, Code: "invalid_response", Message: fmt.Sprintf("could not decode response: %v", err)}
		}
	}
	return nil
}

// Error codes the identifier, requirements and link calls answer with. Compare with
// Error.Code, or use HasCode.
const (
	// CodeStrongFactorRequired (403): adding, changing or removing an identifier needs an
	// authenticator app, a passkey or recovery codes first; Details["factors"] lists them.
	CodeStrongFactorRequired = "strong_factor_required"
	// CodeLinkStale (410): the link was sent to a value the account no longer has.
	CodeLinkStale = "link_stale"
	// CodeLinkOtherBrowser (400): the magic link was opened where it was not asked for. Nobody
	// is signed in and the link stays usable: open it in the browser or app that asked, or
	// enter the code from the same email there.
	CodeLinkOtherBrowser = "link_other_browser"
	// CodeMagicLinkNotStarted (Status 0, nothing was sent): this client has no live magic-link
	// verifier. It did not ask for a link, or asked more than 15 minutes ago.
	CodeMagicLinkNotStarted = "magic_link_not_started"
	// CodeRequirementsPending (403): the token belongs to a sign-in that still has
	// requirements (Details["requirements"]); it is never a signed-in user.
	CodeRequirementsPending = "requirements_pending"
	// CodeIdentifierTaken (409): another account uses the value.
	CodeIdentifierTaken = "identifier_taken"
	// CodeIdentifierChangeRequired (409, Management API): a user update cannot change
	// identifiers; the owner uses the user identifier calls (no codes, no 2FA).
	CodeIdentifierChangeRequired = "identifier_change_required"
	// CodeIdentifierChange2FARequired (409, end user): the profile update cannot change email,
	// phone or username; start an identifier change. Details["field"] ("email", "phone" or
	// "username"), Details["factors"] (the strong factors the account has, e.g. "totp",
	// "passkey", "recovery_code"; empty means set one up first) and Details["steps"]
	// (["factor", "new_code"]).
	CodeIdentifierChange2FARequired = "identifier_change_2fa_required"
	// CodeLastIdentifier (409): the user's last identifier cannot be removed.
	CodeLastIdentifier = "last_identifier"
	// CodeRequiredIdentifier (409): the last value of a required kind cannot be removed.
	CodeRequiredIdentifier = "required_identifier"
	// CodeIdentifiersFrozen (423): identifier changes are frozen after a dispute.
	CodeIdentifiersFrozen = "identifiers_frozen"
	// CodeLabelsNotAllowed (400): users cannot choose labels at sign-up.
	CodeLabelsNotAllowed = "labels_not_allowed"
	// CodeMissingIdentifier (400): give at least one email, phone or username.
	CodeMissingIdentifier = "missing_identifier"
	// CodePlanLimit (402): the plan does not allow it (for example a second value of a kind
	// on the Free plan).
	CodePlanLimit = "plan_limit"
	// CodeCustomFieldNotDeletable (422): a custom field is deleted only after 30 days off.
	CodeCustomFieldNotDeletable = "custom_field_not_deletable"
	// CodeInvalidEmail, CodeInvalidPhone and CodeInvalidUsername (400): a malformed value.
	CodeInvalidEmail    = "invalid_email"
	CodeInvalidPhone    = "invalid_phone"
	CodeInvalidUsername = "invalid_username"
)

// HasCode reports whether err is (or wraps) an *Error with this code.
func HasCode(err error, code string) bool {
	var fe *Error
	return errors.As(err, &fe) && fe.Code == code
}

// Factors returns Details["factors"] as strings (strong_factor_required: the factors to
// enable first; mfa calls: the factors the user can use). Nil when there are none.
func (e *Error) Factors() []string {
	return stringList(e.Details["factors"])
}

// Requirements returns Details["requirements"] as strings (requirements_pending). Nil when
// there are none.
func (e *Error) Requirements() []string {
	return stringList(e.Details["requirements"])
}

func stringList(v any) []string {
	list, ok := v.([]any)
	if !ok {
		if s, ok := v.([]string); ok {
			return s
		}
		return nil
	}
	out := make([]string, 0, len(list))
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
