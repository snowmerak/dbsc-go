package sessionauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/snowmerak/dbsc-go/lib/protocol"
	"github.com/snowmerak/dbsc-go/lib/session"
)

var (
	// ErrInvalidProof indicates that the client must sign a current challenge.
	ErrInvalidProof = errors.New("invalid DBSC proof")
	// ErrInvalidOrigin indicates a non-HTTPS or cross-origin DBSC request.
	ErrInvalidOrigin = errors.New("DBSC requires a same-origin HTTPS request")
)

// Lifetimes controls the expiry of the cookie, backend session, and proof challenge.
type Lifetimes struct {
	Cookie, Session, Challenge time.Duration
}

// DefaultChallengeTTL is the lifetime of a server-issued challenge by default.
const DefaultChallengeTTL = 2 * time.Minute

// Browsers start Max-Age on receipt and store it in whole seconds.
const cookieDeliveryAllowance = 2 * time.Second

// RequestOrigin derives the HTTPS origin from the connection and request host.
// The Origin header is optional on browser-generated requests.
func RequestOrigin(tls bool, host, requestOrigin string) (string, error) {
	if !tls {
		return "", ErrInvalidOrigin
	}
	u, err := url.Parse("https://" + host)
	if err != nil || u.Host != host || u.Hostname() == "" {
		return "", ErrInvalidOrigin
	}
	origin := "https://" + strings.ToLower(strings.TrimSuffix(host, ":443"))
	if requestOrigin != "" && requestOrigin != origin {
		return "", ErrInvalidOrigin
	}
	return origin, nil
}

// Start creates a login session and its first short-lived cookie.
func Start(ctx context.Context, store session.Store, userID, origin string, ttls Lifetimes) (*session.Session, string, error) {
	now := time.Now()
	sess := &session.Session{
		ID:        session.NewID(),
		UserID:    strings.Clone(userID),
		State:     session.StateActive,
		CreatedAt: now,
	}
	issueChallenge(sess, now, ttls.Challenge)
	cookie := issueCookie(sess, origin, now, ttls)
	if sess.ExpiresAt == nil || sess.Cookie.ExpiresAt.Before(*sess.ExpiresAt) {
		expiresAt := sess.Cookie.ExpiresAt
		sess.ExpiresAt = &expiresAt
	}
	if err := store.Create(ctx, sess); err != nil {
		return nil, "", err
	}
	return sess, cookie, nil
}

// Get checks the cookie's origin, fingerprint, and deadline before authenticating a request.
func Get(ctx context.Context, store session.Store, origin, cookie string) (*session.Session, error) {
	id, secret, ok := strings.Cut(cookie, ".")
	if !ok || len(id) != 36 || len(secret) != base64.RawURLEncoding.EncodedLen(32) {
		return nil, session.ErrSessionNotFound
	}
	sess, err := store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(cookie))
	if sessionExpired(sess) || sess.Cookie == nil || sess.Cookie.Origin != origin || !time.Now().Before(sess.Cookie.ExpiresAt) ||
		subtle.ConstantTimeCompare(digest[:], sess.Cookie.Digest[:]) != 1 {
		return nil, session.ErrSessionNotFound
	}
	return sess, nil
}

// Refresh loads a bound session and resolves a concurrent challenge write with
// the latest challenge. A losing request never reuses its submitted proof.
func Refresh(ctx context.Context, store session.Store, id, origin, proof string, ttls Lifetimes) (*session.Session, string, error) {
	current, err := store.Get(ctx, id)
	if err != nil {
		return nil, "", err
	}
	if !current.IsBound() {
		return nil, "", session.ErrSessionNotFound
	}
	updated, cookie, err := VerifyAndRotate(ctx, store, current, origin, proof, ttls)
	if !errors.Is(err, session.ErrChallengeChanged) {
		return updated, cookie, err
	}

	current, err = store.Get(ctx, id)
	if err != nil {
		return nil, "", err
	}
	if !current.IsBound() || sessionExpired(current) || current.Cookie == nil || current.Cookie.Origin != origin {
		return nil, "", session.ErrSessionNotFound
	}
	now := time.Now()
	if now.Before(current.ChallengeExpiresAt) {
		return current, "", ErrInvalidProof
	}
	return refreshChallenge(ctx, store, current, now, ttls.Challenge)
}

func sessionExpired(sess *session.Session) bool {
	return sess.ExpiresAt != nil && !time.Now().Before(*sess.ExpiresAt)
}

// VerifyAndRotate binds or refreshes a same-origin session and consumes its challenge.
// For an invalid refresh proof it returns the session with the challenge to send in a 403.
func VerifyAndRotate(ctx context.Context, store session.Store, current *session.Session, origin, token string, ttls Lifetimes) (*session.Session, string, error) {
	if sessionExpired(current) || current.Cookie == nil || current.Cookie.Origin != origin {
		return nil, "", session.ErrSessionNotFound
	}

	now := time.Now()
	next := *current
	if !now.Before(current.ChallengeExpiresAt) {
		return refreshChallenge(ctx, store, current, now, ttls.Challenge)
	}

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
		key, err := protocol.VerifyRefreshProofKey(token, current.Challenge, current.PublicKey, current.Algorithm)
		if err != nil {
			return current, "", ErrInvalidProof
		}
		next.PublicKey = key
	default:
		return nil, "", session.ErrSessionNotFound
	}

	now = time.Now()
	if !now.Before(current.ChallengeExpiresAt) {
		return refreshChallenge(ctx, store, current, now, ttls.Challenge)
	}

	// Keep a unique stored value for the atomic update. A refresh gets a new
	// challenge on demand, so a challenge cannot age while cached by the browser.
	next.Challenge = rand.Text()
	next.ChallengeExpiresAt = time.Time{}
	cookie := issueCookie(&next, origin, now, ttls)
	if err := store.UpdateIfChallenge(ctx, current.Challenge, &next); err != nil {
		return nil, "", err
	}
	return &next, cookie, nil
}

func refreshChallenge(ctx context.Context, store session.Store, current *session.Session, now time.Time, ttl time.Duration) (*session.Session, string, error) {
	if !current.IsBound() {
		return nil, "", ErrInvalidProof
	}
	next := *current
	issueChallenge(&next, now, ttl)
	if err := store.UpdateIfChallenge(ctx, current.Challenge, &next); err != nil {
		return nil, "", err
	}
	return &next, "", ErrInvalidProof
}

// CookieMaxAge converts a positive TTL to the whole seconds used in Set-Cookie.
func CookieMaxAge(ttl time.Duration) int {
	return int((ttl-1)/time.Second + 1)
}

func issueChallenge(sess *session.Session, now time.Time, ttl time.Duration) {
	sess.Challenge = rand.Text()
	sess.ChallengeExpiresAt = now.Add(ttl)
}

func issueCookie(sess *session.Session, origin string, now time.Time, ttls Lifetimes) string {
	var secret [32]byte
	rand.Read(secret[:])
	cookie := sess.ID + "." + base64.RawURLEncoding.EncodeToString(secret[:])
	sess.Cookie = &session.CookieCredential{
		Origin:    origin,
		Digest:    sha256.Sum256([]byte(cookie)),
		ExpiresAt: now.Add(ttls.Cookie).Add(cookieDeliveryAllowance),
	}
	sess.ExpiresAt = nil
	if ttls.Session > 0 {
		expiresAt := now.Add(ttls.Session)
		sess.ExpiresAt = &expiresAt
	}
	return cookie
}
