package foxlogin

import (
	"bytes"
	"context"
	"encoding/json"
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

// doRequest performs a JSON HTTP request and decodes the response into out (which may be nil
// for calls with no response body, such as sign-out). It is shared by the client and admin
// parts of the SDK.
func doRequest(ctx context.Context, client *http.Client, method, url string, headers map[string]string, body any, out any) error {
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
