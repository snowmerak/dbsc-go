package fiber

import (
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/snowmerak/dbsc-go/lib/protocol"
	"github.com/snowmerak/dbsc-go/lib/session"
	"github.com/snowmerak/dbsc-go/lib/wrapper/internal/sessionauth"
)

// Config represents the DBSC Manager configuration.
type Config struct {
	Store            session.Store
	CookieName       string
	CookiePath       string
	RegistrationPath string                                    // Defaults to /dbsc/register.
	RefreshPath      string                                    // Defaults to /dbsc/refresh.
	CookieDomain     string                                    // Deprecated: DBSC cookies are host-only.
	Secure           bool                                      // Deprecated: DBSC cookies always use Secure.
	SameSite         string                                    // "Lax", "Strict", "None", or "Disabled".
	CookieTTL        time.Duration                             // Time-to-live for each issued cookie
	ChallengeTTL     time.Duration                             // Lifetime of a server-issued challenge.
	SessionTTL       time.Duration                             // Time-to-live for the server session. 0 = Infinite.
	Logger           *slog.Logger                              // Optional
	OnEvent          func(typ, user, sessionID, detail string) // Optional asynchronous registration and refresh callback
}

// Manager is the fully autonomous DBSC handler.
type Manager struct {
	cfg       Config
	cookies   sessionauth.CookieSettings
	configErr error
	lifetimes sessionauth.Lifetimes
	events    *sessionauth.EventDispatcher
}

// New creates a new DBSC Manager.
func New(cfg Config) *Manager {
	if cfg.CookieTTL <= 0 {
		cfg.CookieTTL = time.Hour
	}
	if cfg.ChallengeTTL <= 0 {
		cfg.ChallengeTTL = sessionauth.DefaultChallengeTTL
	}
	sameSite, sameSiteErr := sessionauth.ParseSameSite(cfg.SameSite)
	cookies, configErr := (sessionauth.CookieSettings{
		Name: cfg.CookieName, Path: cfg.CookiePath, RegistrationPath: cfg.RegistrationPath,
		RefreshPath: cfg.RefreshPath, SameSite: sameSite,
	}).WithDefaults()
	configErr = errors.Join(sameSiteErr, configErr)
	return &Manager{
		cfg:       cfg,
		cookies:   cookies,
		configErr: configErr,
		events:    sessionauth.NewEventDispatcher(cfg.OnEvent, cfg.Logger),
		lifetimes: sessionauth.Lifetimes{
			Cookie: cfg.CookieTTL, Session: cfg.SessionTTL, Challenge: cfg.ChallengeTTL,
		},
	}
}

// InitiateSession creates an initial session, saves it, and injects the cookie & DBSC registration header.
func (m *Manager) InitiateSession(c fiber.Ctx, userID string) (*session.Session, error) {
	if m.configErr != nil {
		return nil, m.configErr
	}
	origin, err := sessionauth.RequestOrigin(c.RequestCtx().IsTLS(), string(c.Request().Header.Host()), c.Get("Origin"))
	if err != nil {
		return nil, err
	}
	sess, cookie, err := sessionauth.Start(c.Context(), m.cfg.Store, userID, origin, m.lifetimes)
	if err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}
	c.Response().Header.Add("Set-Cookie", m.cookies.Header(cookie, m.cfg.CookieTTL))

	// Send Secure-Session-Registration header.
	reg := &protocol.Registration{
		Algorithms: []protocol.Algorithm{protocol.AlgorithmES256, protocol.AlgorithmRS256},
		Path:       m.cookies.RegistrationPath,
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
	if m.configErr != nil {
		return nil, m.configErr
	}
	origin, err := sessionauth.RequestOrigin(c.RequestCtx().IsTLS(), string(c.Request().Header.Host()), c.Get("Origin"))
	if err != nil {
		return nil, err
	}
	return sessionauth.Get(c.Context(), m.cfg.Store, origin, c.Cookies(m.cookies.Name))
}

// RegisterHandler returns a fiber.Handler that automatically handles DBSC registration.
func (m *Manager) RegisterHandler() fiber.Handler {
	return func(c fiber.Ctx) error {
		sess, err := m.GetSession(c)
		switch {
		case errors.Is(err, session.ErrSessionNotFound), errors.Is(err, sessionauth.ErrInvalidOrigin):
			return fiber.NewError(fiber.StatusUnauthorized, "invalid session")
		case err != nil:
			return fiber.NewError(fiber.StatusServiceUnavailable, "session store unavailable")
		}

		if sess.State != session.StateActive {
			return fiber.NewError(fiber.StatusBadRequest, "session is not in active state for registration")
		}

		updated, cookie, err := sessionauth.VerifyAndRotate(c.Context(), m.cfg.Store, sess, sess.Cookie.Origin,
			protocol.DecodeRequestHeader(c.Get("Secure-Session-Response")), m.lifetimes)
		switch {
		case errors.Is(err, sessionauth.ErrInvalidProof):
			return c.Status(fiber.StatusForbidden).SendString("invalid or expired registration proof")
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
		m.events.Notify("REGISTER", sess.UserID, sess.ID, "alg="+sess.Algorithm)

		instruction := m.cookies.Instruction(sess)
		c.Response().Header.Add("Set-Cookie", m.cookies.Header(cookie, m.cfg.CookieTTL))

		return c.JSON(instruction)
	}
}

// RefreshHandler returns a fiber.Handler that automatically handles DBSC refreshes.
func (m *Manager) RefreshHandler() fiber.Handler {
	return func(c fiber.Ctx) error {
		if m.configErr != nil {
			return fiber.NewError(fiber.StatusServiceUnavailable, "DBSC configuration unavailable")
		}
		origin, err := sessionauth.RequestOrigin(c.RequestCtx().IsTLS(), string(c.Request().Header.Host()), c.Get("Origin"))
		if err != nil {
			return fiber.NewError(fiber.StatusForbidden, err.Error())
		}
		id := ParseSessionID(c)
		if id == "" {
			return fiber.NewError(fiber.StatusBadRequest, "missing or invalid session identifier")
		}
		sess, cookie, err := sessionauth.Refresh(c.Context(), m.cfg.Store, id, origin,
			protocol.DecodeRequestHeader(c.Get("Secure-Session-Response")), m.lifetimes)
		switch {
		case errors.Is(err, sessionauth.ErrInvalidProof):
			SetChallenge(c, &protocol.Challenge{Value: sess.Challenge, SessionID: sess.ID})
			return c.Status(fiber.StatusForbidden).SendString("Secure-Session-Challenge issued")
		case errors.Is(err, session.ErrSessionNotFound):
			return fiber.NewError(fiber.StatusUnauthorized, "invalid session")
		case err != nil:
			return fiber.NewError(fiber.StatusServiceUnavailable, "session renewal temporarily unavailable")
		}

		if m.cfg.Logger != nil {
			m.cfg.Logger.Info("DBSC Session Refreshed", "user", sess.UserID, "session", sess.ID)
		}
		if m.cfg.OnEvent != nil {
			m.events.Notify("REFRESH", sess.UserID, sess.ID, "session extended")
		}

		instruction := m.cookies.Instruction(sess)
		c.Response().Header.Add("Set-Cookie", m.cookies.Header(cookie, m.cfg.CookieTTL))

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

// ParseSessionResponse decodes the Secure-Session-Response request header without verification.
func ParseSessionResponse(c fiber.Ctx) (*protocol.ProofJWT, string, error) {
	raw := c.Get("Secure-Session-Response")
	raw = protocol.DecodeRequestHeader(raw)
	return protocol.DecodeProofJWT(raw)
}

// ParseSessionID reads the DBSC identifier from the refresh request's structured header.
func ParseSessionID(c fiber.Ctx) string {
	return protocol.DecodeRequestHeader(c.Get("Sec-Secure-Session-Id"))
}
