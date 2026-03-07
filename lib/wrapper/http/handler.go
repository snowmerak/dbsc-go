package http

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/snowmerak/dbsc-go/lib/protocol"
)

// IdentifyFunc extracts the user ID from an HTTP request.
// Implementations may read from cookies, Authorization header, session tokens, etc.
type IdentifyFunc func(r *http.Request) (userID string, err error)

// RegistrationFunc is a callback that processes a DBSC registration request.
// It receives the user ID (from IdentifyFunc), the parsed JWT proof, and its signature.
// It returns session instructions and an optional challenge for subsequent refreshes.
type RegistrationFunc func(ctx context.Context, userID string, proof *protocol.ProofJWT, signature string) (*protocol.SessionInstruction, *protocol.Challenge, error)

// RefreshFunc is a callback that processes a DBSC refresh request.
// It receives the user ID, session ID, parsed JWT proof, and signature.
// It returns updated session instructions and a new challenge.
type RefreshFunc func(ctx context.Context, userID string, sessionID string, proof *protocol.ProofJWT, signature string) (*protocol.SessionInstruction, *protocol.Challenge, error)

// RegistrationHandler creates an http.Handler for the DBSC registration endpoint.
// The identify function is called first to determine which user is making the request.
// The browser sends a POST with the Secure-Session-Response header containing a JWT proof.
// The handler parses the proof, calls fn with the user ID, and returns SessionInstruction as JSON.
func RegistrationHandler(identify IdentifyFunc, fn RegistrationFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		userID, err := identify(r)
		if err != nil {
			http.Error(w, "unauthorized: "+err.Error(), http.StatusUnauthorized)
			return
		}

		proof, sig, err := ParseSessionResponse(r)
		if err != nil {
			http.Error(w, "invalid Secure-Session-Response: "+err.Error(), http.StatusBadRequest)
			return
		}

		instruction, challenge, err := fn(r.Context(), userID, proof, sig)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		if challenge != nil {
			SetChallenge(w, challenge)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(instruction)
	})
}

// RefreshHandler creates an http.Handler for the DBSC refresh endpoint.
// The identify function is called first to determine which user is making the request.
// The browser sends a POST with the Sec-Secure-Session-Id and Secure-Session-Response headers.
// The handler parses both, calls fn with user ID and session ID, and returns SessionInstruction as JSON.
func RefreshHandler(identify IdentifyFunc, fn RefreshFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		userID, err := identify(r)
		if err != nil {
			http.Error(w, "unauthorized: "+err.Error(), http.StatusUnauthorized)
			return
		}

		sessionID := ParseSessionID(r)
		if sessionID == "" {
			http.Error(w, "missing Sec-Secure-Session-Id header", http.StatusBadRequest)
			return
		}

		proof, sig, err := ParseSessionResponse(r)
		if err != nil {
			http.Error(w, "invalid Secure-Session-Response: "+err.Error(), http.StatusBadRequest)
			return
		}

		instruction, challenge, err := fn(r.Context(), userID, sessionID, proof, sig)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		if challenge != nil {
			SetChallenge(w, challenge)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(instruction)
	})
}

// --- Header Helpers ---

// SetRegistration sets the Secure-Session-Registration response header.
func SetRegistration(w http.ResponseWriter, reg *protocol.Registration) {
	w.Header().Set(reg.HeaderName(), reg.Serialize())
}

// SetChallenge sets the Secure-Session-Challenge response header.
func SetChallenge(w http.ResponseWriter, ch *protocol.Challenge) {
	w.Header().Set(ch.HeaderName(), ch.Serialize())
}

// ParseSessionResponse parses the Secure-Session-Response request header
// and returns the decoded DBSC proof JWT and its signature.
func ParseSessionResponse(r *http.Request) (*protocol.ProofJWT, string, error) {
	raw := r.Header.Get("Secure-Session-Response")
	raw = trimQuotes(raw)
	return protocol.DecodeProofJWT(raw)
}

// ParseSessionID parses the Sec-Secure-Session-Id request header.
// Falls back to "session_id" query parameter for test UIs,
// since browsers block Sec- prefixed headers from JavaScript.
func ParseSessionID(r *http.Request) string {
	id := trimQuotes(r.Header.Get("Sec-Secure-Session-Id"))
	if id == "" {
		id = r.URL.Query().Get("session_id")
	}
	return id
}

// trimQuotes removes surrounding double quotes from structured header string values.
func trimQuotes(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}
