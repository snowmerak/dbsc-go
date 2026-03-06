//go:build ignore

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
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

// --- Helper Functions ---

func generateChallenge() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		log.Printf("failed to generate challenge: %v", err)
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
	return sess, nil
}

func handleRegistration(ctx context.Context, userID string, proof *protocol.ProofJWT, signature string) (*protocol.SessionInstruction, *protocol.Challenge, error) {
	log.Printf("[DBSC Registration] user=%s, alg=%s", userID, proof.Header.Algorithm)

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
		return nil, nil, fmt.Errorf("no active session for user %s", userID)
	}

	sess.State = session.StateBound
	sess.PublicKey = proof.Header.JWK
	sess.Algorithm = proof.Header.Algorithm
	sess.Challenge = generateChallenge()

	if err := store.Update(ctx, sess); err != nil {
		return nil, nil, fmt.Errorf("update session: %w", err)
	}

	newChallenge := &protocol.Challenge{
		Value:     sess.Challenge,
		SessionID: sess.ID,
	}

	instruction := &protocol.SessionInstruction{
		SessionIdentifier: sess.ID,
		RefreshURL:        "/dbsc/refresh",
		Scope: &protocol.SessionScope{
			IncludeSite: false,
		},
		Credentials: []protocol.SessionCredential{
			{
				Type:       "cookie",
				Name:       "session_id",
				Attributes: "Secure; HttpOnly; SameSite=Lax",
			},
		},
	}

	return instruction, newChallenge, nil
}

func handleRefresh(ctx context.Context, userID string, sessionID string, proof *protocol.ProofJWT, signature string) (*protocol.SessionInstruction, *protocol.Challenge, error) {
	log.Printf("[DBSC Refresh] user=%s, session=%s", userID, sessionID)

	sess, err := store.Get(ctx, sessionID)
	if err != nil {
		return nil, nil, fmt.Errorf("get session: %w", err)
	}

	if sess.UserID != userID {
		return nil, nil, fmt.Errorf("session does not belong to user")
	}

	if sess.State != session.StateBound {
		return nil, nil, fmt.Errorf("session is not device-bound")
	}

	sess.Challenge = generateChallenge()
	expiresAt := time.Now().Add(24 * time.Hour)
	sess.ExpiresAt = &expiresAt

	if err := store.Update(ctx, sess); err != nil {
		return nil, nil, fmt.Errorf("update session: %w", err)
	}

	newChallenge := &protocol.Challenge{
		Value:     sess.Challenge,
		SessionID: sess.ID,
	}

	instruction := &protocol.SessionInstruction{
		SessionIdentifier: sess.ID,
		RefreshURL:        "/dbsc/refresh",
		Scope: &protocol.SessionScope{
			IncludeSite: false,
		},
		Credentials: []protocol.SessionCredential{
			{
				Type:       "cookie",
				Name:       "session_id",
				Attributes: "Secure; HttpOnly; SameSite=Lax",
			},
		},
	}

	return instruction, newChallenge, nil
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
