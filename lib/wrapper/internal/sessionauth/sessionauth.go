// Package sessionauth implements credential checks shared by both DBSC wrappers.
package sessionauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/snowmerak/dbsc-go/lib/protocol"
	"github.com/snowmerak/dbsc-go/lib/session"
)

// ErrInvalidProof indicates that the client must sign the current challenge.
var ErrInvalidProof = errors.New("invalid DBSC proof")

// Start creates a login session and its first short-lived cookie.
func Start(ctx context.Context, store session.Store, userID string, cookieTTL, sessionTTL time.Duration) (*session.Session, string, error) {
	now := time.Now()
	sess := &session.Session{
		ID:        session.NewID(),
		UserID:    userID,
		State:     session.StateActive,
		CreatedAt: now,
	}
	cookie := issueCredentials(sess, now, cookieTTL, sessionTTL)
	if err := store.Create(ctx, sess); err != nil {
		return nil, "", err
	}
	return sess, cookie, nil
}

// Get checks the cookie's fingerprint and deadline before authenticating a request.
func Get(ctx context.Context, store session.Store, cookie string) (*session.Session, error) {
	id, secret, ok := strings.Cut(cookie, ".")
	if !ok || len(id) != 36 || len(secret) != base64.RawURLEncoding.EncodedLen(32) {
		return nil, session.ErrSessionNotFound
	}
	sess, err := store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(cookie))
	if sess.Cookie == nil || !time.Now().Before(sess.Cookie.ExpiresAt) ||
		subtle.ConstantTimeCompare(digest[:], sess.Cookie.Digest[:]) != 1 {
		return nil, session.ErrSessionNotFound
	}
	return sess, nil
}

// VerifyAndRotate binds or refreshes a session and atomically consumes its challenge.
func VerifyAndRotate(ctx context.Context, store session.Store, current *session.Session, token string, cookieTTL, sessionTTL time.Duration) (*session.Session, string, error) {
	// Sessions issued before verification was introduced must be established again.
	if current.Cookie == nil {
		return nil, "", session.ErrSessionNotFound
	}

	next := *current
	switch current.State {
	case session.StateActive:
		header, err := protocol.VerifyRegistrationProof(token, current.Challenge)
		if err != nil {
			return nil, "", ErrInvalidProof
		}
		next.State = session.StateBound
		next.PublicKey = header.JWK
		next.Algorithm = header.Algorithm
	case session.StateBound:
		if err := protocol.VerifyRefreshProof(token, current.Challenge, current.PublicKey, current.Algorithm); err != nil {
			return nil, "", ErrInvalidProof
		}
	default:
		return nil, "", session.ErrSessionNotFound
	}

	cookie := issueCredentials(&next, time.Now(), cookieTTL, sessionTTL)
	if err := store.UpdateIfChallenge(ctx, current.Challenge, &next); err != nil {
		return nil, "", err
	}
	return &next, cookie, nil
}

// CookieMaxAge converts a positive TTL to the whole seconds used in Set-Cookie.
func CookieMaxAge(ttl time.Duration) int {
	return int((ttl-1)/time.Second + 1)
}

func issueCredentials(sess *session.Session, now time.Time, cookieTTL, sessionTTL time.Duration) string {
	var secret [32]byte
	rand.Read(secret[:])
	cookie := sess.ID + "." + base64.RawURLEncoding.EncodeToString(secret[:])
	sess.Cookie = &session.CookieCredential{
		Digest:    sha256.Sum256([]byte(cookie)),
		ExpiresAt: now.Add(cookieTTL),
	}
	sess.Challenge = rand.Text()
	sess.ExpiresAt = nil
	if sessionTTL > 0 {
		expiresAt := now.Add(sessionTTL)
		sess.ExpiresAt = &expiresAt
	}
	return cookie
}
