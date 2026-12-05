package fiber

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/snowmerak/dbsc-go/lib/protocol"
	"github.com/snowmerak/dbsc-go/lib/session"
	"github.com/snowmerak/dbsc-go/lib/wrapper/internal/sessionauth"
)

// Config represents the DBSC Manager configuration.
type Config struct {
	Store        session.Store
	CookieName   string
	CookiePath   string
	CookieDomain string
	Secure       bool
	SameSite     string                                    // "Lax", "Strict", "None"
	CookieTTL    time.Duration                             // Time-to-live for each issued cookie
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
	if cfg.CookieTTL <= 0 {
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

// InitiateSession creates an initial session, saves it, and injects the cookie & DBSC registration header.
func (m *Manager) InitiateSession(c fiber.Ctx, userID string) (*session.Session, error) {
	sess, cookie, err := sessionauth.Start(c.Context(), m.cfg.Store, userID, m.cfg.CookieTTL, m.cfg.SessionTTL)
	if err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}
	m.setCookie(c, cookie)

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

// GetSession authenticates a request using the current, unexpired session cookie.
func (m *Manager) GetSession(c fiber.Ctx) (*session.Session, error) {
	return sessionauth.Get(c.Context(), m.cfg.Store, c.Cookies(m.cfg.CookieName))
}

// RegisterHandler returns a fiber.Handler that automatically handles DBSC registration.
func (m *Manager) RegisterHandler() fiber.Handler {
	return func(c fiber.Ctx) error {
		sess, err := m.GetSession(c)
		if err != nil {
			return fiber.NewError(fiber.StatusUnauthorized, "invalid session")
		}

		if sess.State != session.StateActive {
			return fiber.NewError(fiber.StatusBadRequest, "session is not in active state for registration")
		}

		updated, cookie, err := sessionauth.VerifyAndRotate(c.Context(), m.cfg.Store, sess,
			trimQuotes(c.Get("Secure-Session-Response")), m.cfg.CookieTTL, m.cfg.SessionTTL)
		switch {
		case errors.Is(err, sessionauth.ErrInvalidProof):
			SetChallenge(c, &protocol.Challenge{Value: sess.Challenge})
			return c.Status(fiber.StatusForbidden).SendString("Secure-Session-Challenge issued")
		case errors.Is(err, session.ErrChallengeChanged):
			return fiber.NewError(fiber.StatusConflict, "session challenge changed")
		case errors.Is(err, session.ErrSessionNotFound):
			return fiber.NewError(fiber.StatusUnauthorized, "invalid session")
		case err != nil:
			return fiber.NewError(fiber.StatusInternalServerError, "failed to update session")
		}
		sess = updated

		if m.cfg.Logger != nil {
			m.cfg.Logger.Info("DBSC Device Registered", "user", sess.UserID, "session", sess.ID)
		}
		if m.cfg.OnEvent != nil {
			jwkStr := ""
			if len(sess.PublicKey) > 0 {
				jwkStr = string(sess.PublicKey)
				if len(jwkStr) > 60 {
					jwkStr = jwkStr[:60] + "..."
				}
			}
			m.cfg.OnEvent("REGISTER", sess.UserID, sess.ID, fmt.Sprintf("alg=%s jwk=%s", sess.Algorithm, jwkStr))
		}

		instruction := m.makeInstruction(sess)
		challenge := &protocol.Challenge{Value: sess.Challenge} // Pre-cache the next challenge without session ID
		SetChallenge(c, challenge)
		m.setCookie(c, cookie)

		return c.JSON(instruction)
	}
}

// RefreshHandler returns a fiber.Handler that automatically handles DBSC refreshes.
func (m *Manager) RefreshHandler() fiber.Handler {
	return func(c fiber.Ctx) error {
		sessionID := ParseSessionID(c)
		var sess *session.Session
		var err error
		if sessionID == "" {
			sess, err = m.GetSession(c)
		} else {
			sess, err = m.cfg.Store.Get(c.Context(), sessionID)
		}
		if err != nil {
			return fiber.NewError(fiber.StatusUnauthorized, "invalid session")
		}

		if sess.State != session.StateBound {
			return fiber.NewError(fiber.StatusBadRequest, "session is not bound")
		}

		updated, cookie, err := sessionauth.VerifyAndRotate(c.Context(), m.cfg.Store, sess,
			trimQuotes(c.Get("Secure-Session-Response")), m.cfg.CookieTTL, m.cfg.SessionTTL)
		switch {
		case errors.Is(err, sessionauth.ErrInvalidProof):
			SetChallenge(c, &protocol.Challenge{Value: sess.Challenge, SessionID: sess.ID})
			return c.Status(fiber.StatusForbidden).SendString("Secure-Session-Challenge issued")
		case errors.Is(err, session.ErrChallengeChanged):
			return fiber.NewError(fiber.StatusConflict, "session challenge changed")
		case errors.Is(err, session.ErrSessionNotFound):
			return fiber.NewError(fiber.StatusUnauthorized, "invalid session")
		case err != nil:
			return fiber.NewError(fiber.StatusInternalServerError, "failed to renew session")
		}
		sess = updated

		if m.cfg.Logger != nil {
			m.cfg.Logger.Info("DBSC Session Refreshed", "user", sess.UserID, "session", sess.ID)
		}
		if m.cfg.OnEvent != nil {
			m.cfg.OnEvent("REFRESH", sess.UserID, sess.ID, "session extended")
		}

		instruction := m.makeInstruction(sess)
		challenge := &protocol.Challenge{Value: sess.Challenge} // Pre-cache the next challenge without session ID
		SetChallenge(c, challenge)
		m.setCookie(c, cookie)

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
		MaxAge:   sessionauth.CookieMaxAge(m.cfg.CookieTTL),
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

// ParseSessionResponse decodes the Secure-Session-Response request header without verification.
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
