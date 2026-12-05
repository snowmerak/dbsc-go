package protocol

import (
	"fmt"
	"strings"

	"github.com/dunglas/httpsfv"
)

// --- Secure-Session-Registration (Response Header, §9.1) ---

// Registration represents the Secure-Session-Registration HTTP response header.
// The server sends this header to initiate a new device-bound session.
//
// Example:
//
//	Secure-Session-Registration: (ES256 RS256);path="reg";challenge="cv";authorization="ac"
type Registration struct {
	// Algorithms is the list of supported signing algorithms (ES256, RS256, none).
	Algorithms []Algorithm

	// Path is the registration endpoint URL (absolute or relative).
	Path string

	// Challenge is the challenge value for the session registration.
	Challenge string

	// Authorization is an optional authorization string to be copied into the registration JWT.
	Authorization string

	// ProviderKey is an optional public key for shared-key sessions (SSO).
	ProviderKey string

	// ProviderSessionID is an optional session identifier for shared-key sessions (SSO).
	ProviderSessionID string

	// ProviderURL is an optional URL for shared-key sessions (SSO).
	ProviderURL string
}

// HeaderName returns the HTTP header name for this type.
func (r *Registration) HeaderName() string {
	return "Secure-Session-Registration"
}

// Serialize serializes the Registration into an RFC 9651 structured header value.
func (r *Registration) Serialize() string {
	var algTokens []string
	for _, alg := range r.Algorithms {
		algTokens = append(algTokens, alg.String())
	}

	var sb strings.Builder
	sb.WriteString("(")
	sb.WriteString(strings.Join(algTokens, " "))
	sb.WriteString(")")

	if r.Path != "" {
		sb.WriteString(";path=" + quoteHeaderString(r.Path))
	}
	if r.Challenge != "" {
		sb.WriteString(";challenge=" + quoteHeaderString(r.Challenge))
	}
	if r.Authorization != "" {
		sb.WriteString(";authorization=" + quoteHeaderString(r.Authorization))
	}
	if r.ProviderKey != "" {
		sb.WriteString(";provider_key=" + quoteHeaderString(r.ProviderKey))
	}
	if r.ProviderSessionID != "" {
		sb.WriteString(";provider_session_id=" + quoteHeaderString(r.ProviderSessionID))
	}
	if r.ProviderURL != "" {
		sb.WriteString(";provider_url=" + quoteHeaderString(r.ProviderURL))
	}

	return sb.String()
}

// --- Secure-Session-Challenge (Response Header, §9.2) ---

// Challenge represents the Secure-Session-Challenge HTTP response header.
// The server sends this header to issue a challenge requiring proof of key possession.
//
// Example:
//
//	Secure-Session-Challenge: "new challenge";id="my session"
type Challenge struct {
	// Value is the challenge string issued by the server.
	Value string

	// SessionID is the session identifier this challenge is for.
	SessionID string
}

// HeaderName returns the HTTP header name for this type.
func (c *Challenge) HeaderName() string {
	return "Secure-Session-Challenge"
}

// Serialize serializes the Challenge into an RFC 9651 structured header value.
func (c *Challenge) Serialize() string {
	return quoteHeaderString(c.Value) + ";id=" + quoteHeaderString(c.SessionID)
}

func quoteHeaderString(value string) string {
	escaped := strings.NewReplacer("\\", "\\\\", "\"", "\\\"").Replace(value)
	return "\"" + escaped + "\""
}

// DecodeRequestHeader reads a proof or session ID from a structured string.
// Chrome also sends these values unquoted. Both formats use the same alphabet.
func DecodeRequestHeader(raw string) string {
	value := strings.Trim(raw, " \t")
	if strings.HasPrefix(value, "\"") {
		item, err := httpsfv.UnmarshalItem([]string{value})
		if err != nil {
			return ""
		}
		var ok bool
		value, ok = item.Value.(string)
		if !ok {
			return ""
		}
	}
	if !validRequestValue(value) {
		return ""
	}
	return value
}

func validRequestValue(value string) bool {
	for _, ch := range value {
		switch {
		case '0' <= ch && ch <= '9', 'a' <= ch && ch <= 'z', 'A' <= ch && ch <= 'Z':
		case ch == '-', ch == '_', ch == '.':
		default:
			return false
		}
	}
	return value != ""
}

// --- Secure-Session-Response (Request Header, §9.3) ---

// SessionResponse represents the Secure-Session-Response HTTP request header.
// The client sends this header containing a DBSC proof JWT.
//
// Example:
//
//	Secure-Session-Response: "eyJhbGciOi..."
type SessionResponse struct {
	// JWT is the DBSC proof JWT string.
	JWT string
}

// HeaderName returns the HTTP header name for this type.
func (r *SessionResponse) HeaderName() string {
	return "Secure-Session-Response"
}

// Serialize serializes the SessionResponse into an RFC 9651 structured header value.
func (r *SessionResponse) Serialize() string {
	return quoteHeaderString(r.JWT)
}

// --- Sec-Secure-Session-Id (Request Header, §9.4) ---

// SessionID represents the Sec-Secure-Session-Id HTTP request header.
// The client sends this header with the session identifier during refresh.
//
// Example:
//
//	Sec-Secure-Session-Id: "session-id"
type SessionID struct {
	// ID is the session identifier string.
	ID string
}

// HeaderName returns the HTTP header name for this type.
func (s *SessionID) HeaderName() string {
	return "Sec-Secure-Session-Id"
}

// Serialize serializes the SessionID into an RFC 9651 structured header value.
func (s *SessionID) Serialize() string {
	return quoteHeaderString(s.ID)
}

// --- Secure-Session-Skipped (Request Header, §9.5) ---

// SkipReason represents the reason for skipping a session refresh.
type SkipReason string

const (
	// SkipReasonUnreachable indicates the refresh server was unreachable.
	SkipReasonUnreachable SkipReason = "unreachable"

	// SkipReasonServerError indicates the refresh failed due to a server error.
	SkipReasonServerError SkipReason = "server_error"

	// SkipReasonQuotaExceeded indicates the user agent chose not to refresh
	// (e.g., excessive recent TPM operations).
	SkipReasonQuotaExceeded SkipReason = "quota_exceeded"
)

// SessionSkipped represents the Secure-Session-Skipped HTTP request header.
// The client sends this when a session refresh was skipped.
//
// Example:
//
//	Secure-Session-Skipped: unreachable;session_identifier="123", quota_exceeded;session_identifier="456"
type SessionSkipped struct {
	// Entries is the list of skipped session entries.
	Entries []SkippedEntry
}

// SkippedEntry is a single entry in the Secure-Session-Skipped header.
type SkippedEntry struct {
	// Reason is the coarse-grained reason for skipping (unreachable, server_error, quota_exceeded).
	Reason SkipReason

	// SessionIdentifier is the identifier of the skipped session.
	SessionIdentifier string
}

// HeaderName returns the HTTP header name for this type.
func (s *SessionSkipped) HeaderName() string {
	return "Secure-Session-Skipped"
}

// Serialize serializes the SessionSkipped into an RFC 9651 structured header value.
func (s *SessionSkipped) Serialize() string {
	var parts []string
	for _, entry := range s.Entries {
		part := string(entry.Reason)
		if entry.SessionIdentifier != "" {
			part += fmt.Sprintf(`;session_identifier="%s"`, entry.SessionIdentifier)
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, ", ")
}
