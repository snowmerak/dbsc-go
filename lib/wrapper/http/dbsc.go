package http

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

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
	SameSite     http.SameSite
	CookieTTL    time.Duration                             // Time-to-live for the browser cookie
	SessionTTL   time.Duration                             // Time-to-live for the server session. 0 = Infinite.
	Logger       *slog.Logger                              // Optional
	OnEvent      func(typ, user, sessionID, detail string) // Optional callback for UI events
}

// Manager is the fully autonomous DBSC handler for net/http.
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
	if cfg.SameSite == 0 {
		cfg.SameSite = http.SameSiteLaxMode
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
func (m *Manager) InitiateSession(w http.ResponseWriter, r *http.Request, userID string) (*session.Session, error) {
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

	if err := m.cfg.Store.Create(r.Context(), sess); err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}

	m.setCookie(w, sess.ID)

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

// GetSession extracts the session ID from the request and retrieves it from the store.
// Returns ErrSessionNotFound if the cookie is missing or the session is invalid/expired.
func (m *Manager) GetSession(r *http.Request) (*session.Session, error) {
	cookie, err := r.Cookie(m.cfg.CookieName)
	if err != nil {
		return nil, session.ErrSessionNotFound
	}
	return m.cfg.Store.Get(r.Context(), cookie.Value)
}

// RegisterHandler returns an http.HandlerFunc that automatically handles DBSC registration.
func (m *Manager) RegisterHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		cookie, err := r.Cookie(m.cfg.CookieName)
		if err != nil || cookie.Value == "" {
			http.Error(w, "missing session cookie", http.StatusUnauthorized)
			return
		}

		sess, err := m.cfg.Store.Get(r.Context(), cookie.Value)
		if err != nil {
			http.Error(w, "invalid session", http.StatusUnauthorized)
			return
		}

		if sess.State != session.StateActive {
			http.Error(w, "session is not in active state for registration", http.StatusBadRequest)
			return
		}

		proof, _, err := ParseSessionResponse(r)
		if err != nil {
			challenge := &protocol.Challenge{Value: sess.Challenge} // No ID to avoid Chrome strict match errors
			SetChallenge(w, challenge)
			http.Error(w, "Secure-Session-Challenge issued", http.StatusForbidden)
			return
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

		if err := m.cfg.Store.Update(r.Context(), sess); err != nil {
			http.Error(w, "failed to update session", http.StatusInternalServerError)
			return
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
		SetChallenge(w, challenge)
		m.setCookie(w, instruction.SessionIdentifier)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(instruction)
	}
}

// RefreshHandler returns an http.HandlerFunc that automatically handles DBSC refreshes.
func (m *Manager) RefreshHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		sessionID := ParseSessionID(r)
		if sessionID == "" {
			if cookie, err := r.Cookie(m.cfg.CookieName); err == nil {
				sessionID = cookie.Value
			}
			if sessionID == "" {
				http.Error(w, "missing session identification", http.StatusBadRequest)
				return
			}
		}

		sess, err := m.cfg.Store.Get(r.Context(), sessionID)
		if err != nil {
			http.Error(w, "invalid session", http.StatusUnauthorized)
			return
		}

		if sess.State != session.StateBound {
			http.Error(w, "session is not bound", http.StatusBadRequest)
			return
		}

		_, _, err = ParseSessionResponse(r)
		if err != nil {
			challenge := &protocol.Challenge{Value: sess.Challenge, SessionID: sess.ID} // Restore ID so Chrome knows which session this challenge is for
			SetChallenge(w, challenge)
			http.Error(w, "Secure-Session-Challenge issued", http.StatusForbidden)
			return
		}

		sess.Challenge = generateChallenge()

		if m.cfg.SessionTTL > 0 {
			expiresAt := time.Now().Add(m.cfg.SessionTTL)
			sess.ExpiresAt = &expiresAt
		} else {
			sess.ExpiresAt = nil
		}

		if err := m.cfg.Store.Update(r.Context(), sess); err != nil {
			http.Error(w, "failed to renew session", http.StatusInternalServerError)
			return
		}

		if m.cfg.Logger != nil {
			m.cfg.Logger.Info("DBSC Session Refreshed", "user", sess.UserID, "session", sess.ID)
		}
		if m.cfg.OnEvent != nil {
			m.cfg.OnEvent("REFRESH", sess.UserID, sess.ID, "session extended")
		}

		instruction := m.makeInstruction(sess)
		challenge := &protocol.Challenge{Value: sess.Challenge} // Pre-cache the next challenge without session ID
		SetChallenge(w, challenge)
		m.setCookie(w, sessionID)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(instruction)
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
		Scope:             &protocol.SessionScope{IncludeSite: false},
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
		Domain:   m.cfg.CookieDomain,
		Secure:   m.cfg.Secure,
		HttpOnly: true,
		SameSite: m.cfg.SameSite,
		MaxAge:   int(m.cfg.CookieTTL.Seconds()),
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

// ParseSessionResponse parses the Secure-Session-Response request header.
func ParseSessionResponse(r *http.Request) (*protocol.ProofJWT, string, error) {
	raw := r.Header.Get("Secure-Session-Response")
	raw = trimQuotes(raw)
	return protocol.DecodeProofJWT(raw)
}

// ParseSessionID parses the Sec-Secure-Session-Id request header.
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
