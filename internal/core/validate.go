package core

// Format checks that run before anything is sent. The API applies the same rules (and
// decides), so these only give users a faster, clearer error.

import (
	"regexp"
	"strings"
	"unicode/utf16"
)

var (
	emailPattern    = regexp.MustCompile(`^[^\s@]+@[^\s@.][^\s@]*\.[^\s@.]+$`)
	phoneStrip      = regexp.MustCompile(`[\s\-()]`)
	phonePattern    = regexp.MustCompile(`^\+[1-9]\d{6,14}$`)
	usernamePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{3,32}$`)
)

// IsValidEmail reports whether email looks like an email address: one "@" with 1 to 64
// characters before it, a domain with a dot after it (no empty labels such as ".."), no
// spaces, and at most 254 characters in total. Surrounding spaces are ignored. It does not
// prove the address exists: Fox Login sends a 6-digit code for that.
//
// Example:
//
//	foxlogin.IsValidEmail("ayse@anka.com.tr") // true
//	foxlogin.IsValidEmail("ayse@anka")        // false: no dot in the domain
func IsValidEmail(email string) bool {
	e := strings.TrimSpace(email)
	if utf16Len(e) > 254 {
		return false
	}
	at := strings.LastIndex(e, "@")
	if at < 0 {
		return false
	}
	if n := utf16Len(e[:at]); n < 1 || n > 64 {
		return false
	}
	return emailPattern.MatchString(e) && !strings.Contains(e[at:], "..")
}

// NormalizePhone returns a phone number in the international (E.164) form Fox Login stores:
// surrounding spaces, inner spaces, dashes and brackets are removed, and the result must be a
// "+", the country code ("+90" Türkiye, "+49" Germany, "+1" USA...) and 7 to 15 digits in
// total. ok is false when the input can't be one (for example a local number without the
// country code).
//
// Example:
//
//	foxlogin.NormalizePhone("+90 532 123 45 67") // "+905321234567", true
//	foxlogin.NormalizePhone("0532 123 45 67")    // "", false: the country code is missing
func NormalizePhone(phone string) (normalized string, ok bool) {
	p := phoneStrip.ReplaceAllString(strings.TrimSpace(phone), "")
	if !phonePattern.MatchString(p) {
		return "", false
	}
	return p, true
}

// IsValidPhone reports whether phone is an international number: a "+", the country code and
// 7 to 15 digits, ignoring spaces, dashes and brackets (see NormalizePhone).
//
// Example:
//
//	foxlogin.IsValidPhone("+1 415 555 2671") // true
//	foxlogin.IsValidPhone("05321234567")     // false: needs + and the country code
func IsValidPhone(phone string) bool {
	_, ok := NormalizePhone(phone)
	return ok
}

// IsValidUsername reports whether username (surrounding spaces ignored) is 3 to 32 characters
// of letters, digits, "_", "." and "-". It has no "@", so a username never looks like an email
// address. Usernames are unique in the application, ignoring case: check with
// Client.CheckAvailability.
//
// Example:
//
//	foxlogin.IsValidUsername("ece_k") // true
//	foxlogin.IsValidUsername("a@b")   // false
func IsValidUsername(username string) bool {
	return usernamePattern.MatchString(strings.TrimSpace(username))
}

// utf16Len counts UTF-16 code units, the same length the other Fox Login SDKs and the API use.
func utf16Len(s string) int {
	return len(utf16.Encode([]rune(s)))
}

// IdentifierKind reads what a single sign-in box holds, like Fox Login does: trimmed, with an
// "@" it is an email address; without spaces, dashes, brackets and dots, a leading "+" and
// digits make it a phone number; with the application's default calling code (e.g. "90"), a
// national number of 6 or more digits (a leading 0 dropped, a leading 00 read as +) becomes
// "+<code><number>"; anything else is a username. It returns the kind (IdentifierEmail,
// IdentifierPhone or IdentifierUsername) and the value to send.
//
// Example:
//
//	foxlogin.IdentifierKind("ece@anka.com", "")      // "email", "ece@anka.com"
//	foxlogin.IdentifierKind("+90 532 123 45 67", "") // "phone", "+905321234567"
//	foxlogin.IdentifierKind("0532 123 45 67", "90")  // "phone", "+905321234567"
//	foxlogin.IdentifierKind("ece_k", "")             // "username", "ece_k"
func IdentifierKind(typed, defaultCallingCode string) (kind, value string) {
	t := strings.TrimSpace(typed)
	if strings.Contains(t, "@") {
		return IdentifierEmail, t
	}
	compact := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '-', '(', ')', '.':
			return -1
		}
		return r
	}, t)
	if rest, ok := strings.CutPrefix(compact, "+"); ok && rest != "" && allDigits(rest) {
		return IdentifierPhone, compact
	}
	if defaultCallingCode != "" && len(compact) >= 6 && allDigits(compact) {
		if intl, ok := strings.CutPrefix(compact, "00"); ok {
			return IdentifierPhone, "+" + intl
		}
		return IdentifierPhone, "+" + defaultCallingCode + strings.TrimPrefix(compact, "0")
	}
	return IdentifierUsername, t
}

func allDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}
