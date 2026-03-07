package fiber

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/snowmerak/dbsc-go/lib/protocol"
	"github.com/snowmerak/dbsc-go/lib/session"
)

// Config represents the DBSC Manager configuration.
type Config struct {
	Store        session.Store
	CookieName   string
	CookiePath   string
	CookieDomain string
	Secure       bool
	SameSite     string                                    // "Lax", "Strict", "None"
	CookieTTL    time.Duration                             // Time-to-live for the browser cookie
	SessionTTL   time.Duration                             // Time-to-live for the server session. 0 = Infinite.
	Logger       *slog.Logger                              // Optional
	OnEvent      func(typ, user, sessionID, detail string) // Optional callback for UI events
}

// Manager is the fully autonomous DBSC handler.
type Manager struct {
	cfg Config
}

// New creates a new DBSC Manager.
func New(cfg Config) *Manager {
	if cfg.CookieName == "" {
		cfg.CookieName = "session_id"
	}
	if cfg.CookieTTL == 0 {
		cfg.CookieTTL = 1 * time.Hour
	}
	if cfg.CookiePath == "" {
		cfg.CookiePath = "/"
	}
	if cfg.SameSite == "" {
		cfg.SameSite = "Lax"
	}
	return &Manager{cfg: cfg}
}

// generateChallenge generates a random 32-byte hex challenge.
func generateChallenge() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "fallback-challenge"
	}
	return hex.EncodeToString(b)
}

// InitiateSession creates an initial session, saves it, and injects the cookie & DBSC registration header.
func (m *Manager) InitiateSession(c fiber.Ctx, userID string) (*session.Session, error) {
	now := time.Now()

	sess := &session.Session{
		ID:        session.NewID(),
		UserID:    userID,
		State:     session.StateActive,
		Challenge: generateChallenge(),
		CreatedAt: now,
	}

	if m.cfg.SessionTTL > 0 {
		expiresAt := now.Add(m.cfg.SessionTTL)
		sess.ExpiresAt = &expiresAt
	}

	if err := m.cfg.Store.Create(c.Context(), sess); err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}

	m.setCookie(c, sess.ID)

	// Send Secure-Session-Registration header.
	reg := &protocol.Registration{
		Algorithms: []protocol.Algorithm{protocol.AlgorithmES256, protocol.AlgorithmRS256},
		Path:       "/dbsc/register",
		Challenge:  sess.Challenge,
	}
	SetRegistration(c, reg)

	if m.cfg.Logger != nil {
		m.cfg.Logger.Info("DBSC Initializing Login Session", "user", userID, "session", sess.ID)
	}

	return sess, nil
}

// GetSession extracts the session ID from the request and retrieves it from the store.
// Returns ErrSessionNotFound if the cookie is missing or the session is invalid/expired.
func (m *Manager) GetSession(c fiber.Ctx) (*session.Session, error) {
	sessionID := c.Cookies(m.cfg.CookieName)
	if sessionID == "" {
		return nil, session.ErrSessionNotFound
	}
	return m.cfg.Store.Get(c.Context(), sessionID)
}

// RegisterHandler returns a fiber.Handler that automatically handles DBSC registration.
func (m *Manager) RegisterHandler() fiber.Handler {
	return func(c fiber.Ctx) error {
		sessionID := c.Cookies(m.cfg.CookieName)
		if sessionID == "" {
			return fiber.NewError(fiber.StatusUnauthorized, "missing session cookie")
		}

		sess, err := m.cfg.Store.Get(c.Context(), sessionID)
		if err != nil {
			return fiber.NewError(fiber.StatusUnauthorized, "invalid session")
		}

		if sess.State != session.StateActive {
			return fiber.NewError(fiber.StatusBadRequest, "session is not in active state for registration")
		}

		proof, _, err := ParseSessionResponse(c)
		if err != nil {
			challenge := &protocol.Challenge{Value: sess.Challenge} // No ID to avoid Chrome strict match errors
			SetChallenge(c, challenge)
			return c.Status(fiber.StatusForbidden).SendString("Secure-Session-Challenge issued")
		}

		// Bind keys to session.
		sess.State = session.StateBound
		sess.PublicKey = proof.Header.JWK
		sess.Algorithm = proof.Header.Algorithm
		sess.Challenge = generateChallenge()

		if m.cfg.SessionTTL > 0 {
			expiresAt := time.Now().Add(m.cfg.SessionTTL)
			sess.ExpiresAt = &expiresAt
		} else {
			sess.ExpiresAt = nil
		}

		if err := m.cfg.Store.Update(c.Context(), sess); err != nil {
			return fiber.NewError(fiber.StatusInternalServerError, "failed to update session")
		}

		if m.cfg.Logger != nil {
			m.cfg.Logger.Info("DBSC Device Registered", "user", sess.UserID, "session", sess.ID)
		}
		if m.cfg.OnEvent != nil {
			jwkStr := ""
			if len(proof.Header.JWK) > 0 {
				jwkStr = string(proof.Header.JWK)
				if len(jwkStr) > 60 {
					jwkStr = jwkStr[:60] + "..."
				}
			}
			m.cfg.OnEvent("REGISTER", sess.UserID, sess.ID, fmt.Sprintf("alg=%s jwk=%s", proof.Header.Algorithm, jwkStr))
		}

		instruction := m.makeInstruction(sess)
		challenge := &protocol.Challenge{Value: sess.Challenge} // Pre-cache the next challenge without session ID
		SetChallenge(c, challenge)
		m.setCookie(c, instruction.SessionIdentifier)

		return c.JSON(instruction)
	}
}

// RefreshHandler returns a fiber.Handler that automatically handles DBSC refreshes.
func (m *Manager) RefreshHandler() fiber.Handler {
	return func(c fiber.Ctx) error {
		sessionID := ParseSessionID(c)
		if sessionID == "" {
			sessionID = c.Cookies(m.cfg.CookieName)
			if sessionID == "" {
				return fiber.NewError(fiber.StatusBadRequest, "missing session identification")
			}
		}

		sess, err := m.cfg.Store.Get(c.Context(), sessionID)
		if err != nil {
			return fiber.NewError(fiber.StatusUnauthorized, "invalid session")
		}

		if sess.State != session.StateBound {
			return fiber.NewError(fiber.StatusBadRequest, "session is not bound")
		}

		_, _, err = ParseSessionResponse(c)
		if err != nil {
			challenge := &protocol.Challenge{Value: sess.Challenge, SessionID: sess.ID} // Restore ID so Chrome knows which session this challenge is for
			SetChallenge(c, challenge)
			return c.Status(fiber.StatusForbidden).SendString("Secure-Session-Challenge issued")
		}

		sess.Challenge = generateChallenge()

		if m.cfg.SessionTTL > 0 {
			expiresAt := time.Now().Add(m.cfg.SessionTTL)
			sess.ExpiresAt = &expiresAt
		} else {
			sess.ExpiresAt = nil
		}

		if err := m.cfg.Store.Update(c.Context(), sess); err != nil {
			return fiber.NewError(fiber.StatusInternalServerError, "failed to renew session")
		}

		if m.cfg.Logger != nil {
			m.cfg.Logger.Info("DBSC Session Refreshed", "user", sess.UserID, "session", sess.ID)
		}
		if m.cfg.OnEvent != nil {
			m.cfg.OnEvent("REFRESH", sess.UserID, sess.ID, "session extended")
		}

		instruction := m.makeInstruction(sess)
		challenge := &protocol.Challenge{Value: sess.Challenge} // Pre-cache the next challenge without session ID
		SetChallenge(c, challenge)
		m.setCookie(c, sessionID)

		return c.JSON(instruction)
	}
}

// makeInstruction creates the instruction JSON for the browser.
func (m *Manager) makeInstruction(sess *session.Session) *protocol.SessionInstruction {
	return &protocol.SessionInstruction{
		SessionIdentifier: sess.ID,
		RefreshURL:        "/dbsc/refresh",
		Scope:             &protocol.SessionScope{IncludeSite: false},
		Credentials: []protocol.SessionCredential{
			{Type: "cookie", Name: m.cfg.CookieName, Attributes: fmt.Sprintf("Path=%s; Secure; HttpOnly; SameSite=%s", m.cfg.CookiePath, m.cfg.SameSite)},
		},
	}
}

// setCookie injects the Set-Cookie header into the response.
func (m *Manager) setCookie(c fiber.Ctx, value string) {
	c.Cookie(&fiber.Cookie{
		Name:     m.cfg.CookieName,
		Value:    value,
		Path:     m.cfg.CookiePath,
		Domain:   m.cfg.CookieDomain,
		Secure:   m.cfg.Secure,
		HTTPOnly: true,
		SameSite: m.cfg.SameSite,
		MaxAge:   int(m.cfg.CookieTTL.Seconds()),
	})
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

// ParseSessionResponse parses the Secure-Session-Response request header.
func ParseSessionResponse(c fiber.Ctx) (*protocol.ProofJWT, string, error) {
	raw := c.Get("Secure-Session-Response")
	raw = trimQuotes(raw)
	return protocol.DecodeProofJWT(raw)
}

// ParseSessionID parses the Sec-Secure-Session-Id request header.
func ParseSessionID(c fiber.Ctx) string {
	id := trimQuotes(c.Get("Sec-Secure-Session-Id"))
	if id == "" {
		id = c.Query("session_id")
	}
	return id
}

// trimQuotes removes surrounding double quotes.
func trimQuotes(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}
