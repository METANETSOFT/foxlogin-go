package core

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

// S256Challenge is the PKCE challenge of a verifier: base64url (no padding) of its SHA-256.
func S256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// SetIf adds key to body when the value is not the zero value. The invitation endpoints
// refuse unknown and null fields, so only what was given is sent.
func SetIf(body map[string]any, key, value string) {
	if value != "" {
		body[key] = value
	}
}

// DetailString returns Details[key] of an *Error as a string.
func DetailString(err error, key string) (string, bool) {
	var fe *Error
	if !errors.As(err, &fe) {
		return "", false
	}
	v, ok := fe.Details[key].(string)
	return v, ok
}

// InvalidPhone is the local refusal of a phone number that is not an international number.
func InvalidPhone() *Error {
	return &Error{Status: 0, Code: "invalid_field", Message: "phone: an international number such as +905321234567.", Details: map[string]any{"field": "phone"}}
}

// CheckProfilePhone refuses a non-empty profile["phone"] string that is not an international
// number.
func CheckProfilePhone(profile map[string]any) error {
	if phone, ok := profile["phone"].(string); ok && strings.TrimSpace(phone) != "" {
		if _, valid := NormalizePhone(phone); !valid {
			return InvalidPhone()
		}
	}
	return nil
}

// NullableString is nil for "" (JSON null), else s.
func NullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}
