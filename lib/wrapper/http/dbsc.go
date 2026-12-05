package http

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/snowmerak/dbsc-go/lib/protocol"
	"github.com/snowmerak/dbsc-go/lib/session"
	"github.com/snowmerak/dbsc-go/lib/wrapper/internal/sessionauth"
)

// Config represents the DBSC Manager configuration.
type Config struct {
	Store        session.Store
	CookieName   string
	CookiePath   string
	CookieDomain string // Deprecated: DBSC cookies are host-only.
	Secure       bool   // Deprecated: DBSC cookies always use Secure.
	SameSite     http.SameSite
	CookieTTL    time.Duration                             // Time-to-live for each issued cookie
	ChallengeTTL time.Duration                             // Lifetime of a server-issued challenge.
	SessionTTL   time.Duration                             // Time-to-live for the server session. 0 = Infinite.
	Logger       *slog.Logger                              // Optional
	OnEvent      func(typ, user, sessionID, detail string) // Optional asynchronous registration and refresh callback
}

// Manager is the fully autonomous DBSC handler for net/http.
type Manager struct {
	cfg       Config
	lifetimes sessionauth.Lifetimes
	events    *sessionauth.EventDispatcher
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
	if cfg.SameSite == 0 {
		cfg.SameSite = http.SameSiteLaxMode
	}
	if cfg.ChallengeTTL <= 0 {
		cfg.ChallengeTTL = sessionauth.DefaultChallengeTTL
	}
	return &Manager{
		cfg:    cfg,
		events: sessionauth.NewEventDispatcher(cfg.OnEvent, cfg.Logger),
		lifetimes: sessionauth.Lifetimes{
			Cookie: cfg.CookieTTL, Session: cfg.SessionTTL, Challenge: cfg.ChallengeTTL,
		},
	}
}

// InitiateSession creates an initial session, saves it, and injects the cookie & DBSC registration header.
func (m *Manager) InitiateSession(w http.ResponseWriter, r *http.Request, userID string) (*session.Session, error) {
	origin, err := sessionauth.RequestOrigin(r.TLS != nil, r.Host, r.Header.Get("Origin"))
	if err != nil {
		return nil, err
	}
	sess, cookie, err := sessionauth.Start(r.Context(), m.cfg.Store, userID, origin, m.lifetimes)
	if err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}
	m.setCookie(w, cookie)

	// Send Secure-Session-Registration header.
	reg := &protocol.Registration{
		Algorithms: []protocol.Algorithm{protocol.AlgorithmES256, protocol.AlgorithmRS256},
		Path:       "/dbsc/register",
		Challenge:  sess.Challenge,
	}
	SetRegistration(w, reg)

	if m.cfg.Logger != nil {
		m.cfg.Logger.Info("DBSC Initializing Login Session", "user", userID, "session", sess.ID)
	}

	return sess, nil
}

// GetSession authenticates a request using the current, unexpired session cookie.
func (m *Manager) GetSession(r *http.Request) (*session.Session, error) {
	origin, err := sessionauth.RequestOrigin(r.TLS != nil, r.Host, r.Header.Get("Origin"))
	if err != nil {
		return nil, err
	}
	cookie, err := r.Cookie(m.cfg.CookieName)
	if err != nil {
		return nil, session.ErrSessionNotFound
	}
	return sessionauth.Get(r.Context(), m.cfg.Store, origin, cookie.Value)
}

// RegisterHandler returns an http.HandlerFunc that automatically handles DBSC registration.
func (m *Manager) RegisterHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		sess, err := m.GetSession(r)
		if err != nil {
			http.Error(w, "invalid session", http.StatusUnauthorized)
			return
		}

		if sess.State != session.StateActive {
			http.Error(w, "session is not in active state for registration", http.StatusBadRequest)
			return
		}

		updated, cookie, err := sessionauth.VerifyAndRotate(r.Context(), m.cfg.Store, sess, sess.Cookie.Origin,
			protocol.DecodeRequestHeader(r.Header.Get("Secure-Session-Response")), m.lifetimes)
		switch {
		case errors.Is(err, sessionauth.ErrInvalidProof):
			http.Error(w, "invalid or expired registration proof", http.StatusForbidden)
			return
		case errors.Is(err, session.ErrChallengeChanged):
			http.Error(w, "session challenge changed", http.StatusConflict)
			return
		case errors.Is(err, session.ErrSessionNotFound):
			http.Error(w, "invalid session", http.StatusUnauthorized)
			return
		case err != nil:
			http.Error(w, "failed to update session", http.StatusInternalServerError)
			return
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
			m.events.Notify("REGISTER", sess.UserID, sess.ID, fmt.Sprintf("alg=%s jwk=%s", sess.Algorithm, jwkStr))
		}

		instruction := m.makeInstruction(sess)
		m.setCookie(w, cookie)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(instruction)
	}
}

// RefreshHandler returns an http.HandlerFunc that automatically handles DBSC refreshes.
func (m *Manager) RefreshHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		origin, err := sessionauth.RequestOrigin(r.TLS != nil, r.Host, r.Header.Get("Origin"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		id := ParseSessionID(r)
		if id == "" {
			http.Error(w, "missing or invalid session identifier", http.StatusBadRequest)
			return
		}
		sess, err := m.cfg.Store.Get(r.Context(), id)
		if err != nil {
			http.Error(w, "invalid session", http.StatusUnauthorized)
			return
		}

		if sess.State != session.StateBound {
			http.Error(w, "session is not bound", http.StatusBadRequest)
			return
		}

		updated, cookie, err := sessionauth.VerifyAndRotate(r.Context(), m.cfg.Store, sess, origin,
			protocol.DecodeRequestHeader(r.Header.Get("Secure-Session-Response")), m.lifetimes)
		switch {
		case errors.Is(err, sessionauth.ErrInvalidProof):
			SetChallenge(w, &protocol.Challenge{Value: updated.Challenge, SessionID: updated.ID})
			http.Error(w, "Secure-Session-Challenge issued", http.StatusForbidden)
			return
		case errors.Is(err, session.ErrChallengeChanged):
			http.Error(w, "session challenge changed", http.StatusConflict)
			return
		case errors.Is(err, session.ErrSessionNotFound):
			http.Error(w, "invalid session", http.StatusUnauthorized)
			return
		case err != nil:
			http.Error(w, "failed to renew session", http.StatusInternalServerError)
			return
		}
		sess = updated

		if m.cfg.Logger != nil {
			m.cfg.Logger.Info("DBSC Session Refreshed", "user", sess.UserID, "session", sess.ID)
		}
		if m.cfg.OnEvent != nil {
			m.events.Notify("REFRESH", sess.UserID, sess.ID, "session extended")
		}

		instruction := m.makeInstruction(sess)
		m.setCookie(w, cookie)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(instruction)
	}
}

// sameSiteToString converts http.SameSite to its string representation for instruction JSON.
func sameSiteToString(s http.SameSite) string {
	switch s {
	case http.SameSiteLaxMode:
		return "Lax"
	case http.SameSiteStrictMode:
		return "Strict"
	case http.SameSiteNoneMode:
		return "None"
	default:
		return "Lax"
	}
}

// makeInstruction creates the instruction JSON for the browser.
func (m *Manager) makeInstruction(sess *session.Session) *protocol.SessionInstruction {
	return &protocol.SessionInstruction{
		SessionIdentifier: sess.ID,
		RefreshURL:        "/dbsc/refresh",
		Scope:             &protocol.SessionScope{Origin: sess.Cookie.Origin, IncludeSite: false},
		Credentials: []protocol.SessionCredential{
			{Type: "cookie", Name: m.cfg.CookieName, Attributes: fmt.Sprintf("Path=%s; Secure; HttpOnly; SameSite=%s", m.cfg.CookiePath, sameSiteToString(m.cfg.SameSite))},
		},
	}
}

// setCookie injects the Set-Cookie header into the response.
func (m *Manager) setCookie(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     m.cfg.CookieName,
		Value:    value,
		Path:     m.cfg.CookiePath,
		Secure:   true,
		HttpOnly: true,
		SameSite: m.cfg.SameSite,
		MaxAge:   sessionauth.CookieMaxAge(m.cfg.CookieTTL),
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

// ParseSessionResponse decodes the Secure-Session-Response request header without verification.
func ParseSessionResponse(r *http.Request) (*protocol.ProofJWT, string, error) {
	raw := r.Header.Get("Secure-Session-Response")
	raw = protocol.DecodeRequestHeader(raw)
	return protocol.DecodeProofJWT(raw)
}

// ParseSessionID reads the DBSC identifier from the refresh request's structured header.
func ParseSessionID(r *http.Request) string {
	return protocol.DecodeRequestHeader(r.Header.Get("Sec-Secure-Session-Id"))
}
