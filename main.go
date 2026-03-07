//go:build ignore

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/snowmerak/dbsc-go/lib/protocol"
	"github.com/snowmerak/dbsc-go/lib/session"
	"github.com/snowmerak/dbsc-go/lib/session/inmemory"
)

// --- Mock User Database ---

var users = map[string]string{
	"alice": "password123",
	"bob":   "hunter2",
}

func validateLogin(username, password string) bool {
	pw, ok := users[username]
	return ok && pw == password
}

// --- Shared Session Store ---

var store session.Store = inmemory.New()

// --- Event Log ---

type Event struct {
	Time    string `json:"time"`
	Type    string `json:"type"`
	User    string `json:"user,omitempty"`
	Session string `json:"session,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

var (
	eventLog   []Event
	eventLogMu sync.RWMutex
)

func addEvent(typ, user, sessionID, detail string) {
	eventLogMu.Lock()
	defer eventLogMu.Unlock()
	e := Event{
		Time:    time.Now().Format("15:04:05"),
		Type:    typ,
		User:    user,
		Session: sessionID,
		Detail:  detail,
	}
	eventLog = append(eventLog, e)
	if len(eventLog) > 100 {
		eventLog = eventLog[len(eventLog)-100:]
	}
	log.Printf("[%s] user=%s session=%s %s", typ, user, sessionID, detail)
}

func getEvents(since int) []Event {
	eventLogMu.RLock()
	defer eventLogMu.RUnlock()
	if since >= len(eventLog) {
		return nil
	}
	result := make([]Event, len(eventLog)-since)
	copy(result, eventLog[since:])
	return result
}

func getEventCount() int {
	eventLogMu.RLock()
	defer eventLogMu.RUnlock()
	return len(eventLog)
}

// --- Helper Functions ---

func generateChallenge() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "fallback-challenge"
	}
	return hex.EncodeToString(b)
}

func createLoginSession(ctx context.Context, userID string) (*session.Session, error) {
	now := time.Now()
	expiresAt := now.Add(24 * time.Hour)
	sess := &session.Session{
		ID:        session.NewID(),
		UserID:    userID,
		State:     session.StateActive,
		Challenge: generateChallenge(),
		ExpiresAt: &expiresAt,
		CreatedAt: now,
	}
	if err := store.Create(ctx, sess); err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}
	addEvent("LOGIN", userID, sess.ID, fmt.Sprintf("challenge=%s", sess.Challenge[:16]+"..."))
	return sess, nil
}

func handleRegistration(ctx context.Context, userID string, proof *protocol.ProofJWT, signature string) (*protocol.SessionInstruction, *protocol.Challenge, error) {
	sessions, err := store.GetByUserID(ctx, userID)
	if err != nil {
		return nil, nil, fmt.Errorf("get sessions: %w", err)
	}

	var sess *session.Session
	for _, s := range sessions {
		if s.State == session.StateActive {
			sess = s
			break
		}
	}
	if sess == nil {
		addEvent("REG_FAIL", userID, "", "no active session")
		return nil, nil, fmt.Errorf("no active session for user %s", userID)
	}

	jwkStr := ""
	if len(proof.Header.JWK) > 0 {
		jwkStr = string(proof.Header.JWK)
		if len(jwkStr) > 60 {
			jwkStr = jwkStr[:60] + "..."
		}
	}

	sess.State = session.StateBound
	sess.PublicKey = proof.Header.JWK
	sess.Algorithm = proof.Header.Algorithm
	sess.Challenge = generateChallenge()

	if err := store.Update(ctx, sess); err != nil {
		return nil, nil, fmt.Errorf("update session: %w", err)
	}

	addEvent("REGISTER", userID, sess.ID, fmt.Sprintf("alg=%s jwk=%s", proof.Header.Algorithm, jwkStr))

	return makeInstruction(sess), makeChallenge(sess), nil
}

func handleRefresh(ctx context.Context, userID string, sessionID string, proof *protocol.ProofJWT, signature string) (*protocol.SessionInstruction, *protocol.Challenge, error) {
	sess, err := store.Get(ctx, sessionID)
	if err != nil {
		addEvent("REFRESH_FAIL", userID, sessionID, "session not found")
		return nil, nil, fmt.Errorf("get session: %w", err)
	}

	if sess.UserID != userID {
		addEvent("REFRESH_FAIL", userID, sessionID, "user mismatch")
		return nil, nil, fmt.Errorf("session does not belong to user")
	}

	if sess.State != session.StateBound {
		addEvent("REFRESH_FAIL", userID, sessionID, "not bound")
		return nil, nil, fmt.Errorf("session is not device-bound")
	}

	sess.Challenge = generateChallenge()
	expiresAt := time.Now().Add(24 * time.Hour)
	sess.ExpiresAt = &expiresAt

	if err := store.Update(ctx, sess); err != nil {
		return nil, nil, fmt.Errorf("update session: %w", err)
	}

	addEvent("REFRESH", userID, sessionID, "session extended")

	return makeInstruction(sess), makeChallenge(sess), nil
}

func makeInstruction(sess *session.Session) *protocol.SessionInstruction {
	return &protocol.SessionInstruction{
		SessionIdentifier: sess.ID,
		RefreshURL:        "/dbsc/refresh",
		Scope:             &protocol.SessionScope{IncludeSite: false},
		Credentials: []protocol.SessionCredential{
			{Type: "cookie", Name: "session_id", Attributes: "Secure; HttpOnly; SameSite=Lax"},
		},
	}
}

func makeChallenge(sess *session.Session) *protocol.Challenge {
	return &protocol.Challenge{Value: sess.Challenge, SessionID: sess.ID}
}

// --- JSON helpers ---

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TLS cert/key paths.
const (
	certFile = "cert/cert.pem"
	keyFile  = "cert/key.pem"
)

func main() {
	mode := flag.String("mode", "http", "server mode: http or fiber")
	flag.Parse()

	switch *mode {
	case "http":
		runHTTPServer()
	case "fiber":
		runFiberServer()
	default:
		log.Fatalf("unknown mode: %s (use 'http' or 'fiber')", *mode)
	}
}
