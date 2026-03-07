package fiber

import (
	"context"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/snowmerak/dbsc-go/lib/protocol"
)

// IdentifyFunc extracts the user ID from a Fiber request context.
// Implementations may read from cookies, Authorization header, session tokens, etc.
type IdentifyFunc func(c fiber.Ctx) (userID string, err error)

// RegistrationFunc is a callback that processes a DBSC registration request.
// It receives the user ID (from IdentifyFunc), the parsed JWT proof, and its signature.
// It returns session instructions and an optional challenge for subsequent refreshes.
type RegistrationFunc func(ctx context.Context, userID string, proof *protocol.ProofJWT, signature string) (*protocol.SessionInstruction, *protocol.Challenge, error)

// RefreshFunc is a callback that processes a DBSC refresh request.
// It receives the user ID, session ID, parsed JWT proof, and signature.
// It returns updated session instructions and a new challenge.
type RefreshFunc func(ctx context.Context, userID string, sessionID string, proof *protocol.ProofJWT, signature string) (*protocol.SessionInstruction, *protocol.Challenge, error)

// RegistrationHandler creates a fiber.Handler for the DBSC registration endpoint.
// The identify function is called first to determine which user is making the request.
// The browser sends a POST with the Secure-Session-Response header containing a JWT proof.
// The handler parses the proof, calls fn with the user ID, and returns SessionInstruction as JSON.
func RegistrationHandler(identify IdentifyFunc, fn RegistrationFunc) fiber.Handler {
	return func(c fiber.Ctx) error {
		userID, err := identify(c)
		if err != nil {
			return fiber.NewError(fiber.StatusUnauthorized, "unauthorized: "+err.Error())
		}

		proof, sig, err := ParseSessionResponse(c)
		if err != nil {
			return fiber.NewError(fiber.StatusBadRequest, "invalid Secure-Session-Response: "+err.Error())
		}

		instruction, challenge, err := fn(c.Context(), userID, proof, sig)
		if err != nil {
			return fiber.NewError(fiber.StatusInternalServerError, err.Error())
		}

		if challenge != nil {
			SetChallenge(c, challenge)
		}

		return c.JSON(instruction)
	}
}

// RefreshHandler creates a fiber.Handler for the DBSC refresh endpoint.
// The identify function is called first to determine which user is making the request.
// The browser sends a POST with the Sec-Secure-Session-Id and Secure-Session-Response headers.
// The handler parses both, calls fn with user ID and session ID, and returns SessionInstruction as JSON.
func RefreshHandler(identify IdentifyFunc, fn RefreshFunc) fiber.Handler {
	return func(c fiber.Ctx) error {
		userID, err := identify(c)
		if err != nil {
			return fiber.NewError(fiber.StatusUnauthorized, "unauthorized: "+err.Error())
		}

		sessionID := ParseSessionID(c)
		if sessionID == "" {
			return fiber.NewError(fiber.StatusBadRequest, "missing Sec-Secure-Session-Id header")
		}

		proof, sig, err := ParseSessionResponse(c)
		if err != nil {
			return fiber.NewError(fiber.StatusBadRequest, "invalid Secure-Session-Response: "+err.Error())
		}

		instruction, challenge, err := fn(c.Context(), userID, sessionID, proof, sig)
		if err != nil {
			return fiber.NewError(fiber.StatusInternalServerError, err.Error())
		}

		if challenge != nil {
			SetChallenge(c, challenge)
		}

		return c.JSON(instruction)
	}
}

// --- Header Helpers ---

// SetRegistration sets the Secure-Session-Registration response header.
func SetRegistration(c fiber.Ctx, reg *protocol.Registration) {
	c.Set(reg.HeaderName(), reg.Serialize())
}

// SetChallenge sets the Secure-Session-Challenge response header.
func SetChallenge(c fiber.Ctx, ch *protocol.Challenge) {
	c.Set(ch.HeaderName(), ch.Serialize())
}

// ParseSessionResponse parses the Secure-Session-Response request header
// and returns the decoded DBSC proof JWT and its signature.
func ParseSessionResponse(c fiber.Ctx) (*protocol.ProofJWT, string, error) {
	raw := c.Get("Secure-Session-Response")
	raw = trimQuotes(raw)
	return protocol.DecodeProofJWT(raw)
}

// ParseSessionID parses the Sec-Secure-Session-Id request header.
// Falls back to "session_id" query parameter for test UIs,
// since browsers block Sec- prefixed headers from JavaScript.
func ParseSessionID(c fiber.Ctx) string {
	id := trimQuotes(c.Get("Sec-Secure-Session-Id"))
	if id == "" {
		id = c.Query("session_id")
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
