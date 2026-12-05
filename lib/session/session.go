package session

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
)

// ErrSessionNotFound is returned when a session is not found in the store.
var ErrSessionNotFound = errors.New("session: not found")

// ErrSessionAlreadyExists is returned when Create encounters an existing session ID.
var ErrSessionAlreadyExists = errors.New("session: already exists")

// ErrChallengeChanged is returned when a DBSC challenge was already replaced.
var ErrChallengeChanged = errors.New("session: challenge changed")

// ErrSessionOwnerChanged is returned when an update attempts to change the session owner.
var ErrSessionOwnerChanged = errors.New("session: owner changed")

// CookieCredential records the fingerprint and server-side deadline of the active cookie.
type CookieCredential struct {
	Origin    string    `json:"origin"`
	Digest    [32]byte  `json:"digest"`
	ExpiresAt time.Time `json:"expires_at"`
}

// State represents the current state of a session.
type State string

const (
	// StateActive indicates a regular login session (before DBSC binding).
	StateActive State = "active"

	// StateBound indicates a DBSC device-bound session.
	StateBound State = "bound"
)

// Session represents a user session that may optionally be device-bound via DBSC.
type Session struct {
	// ID is the unique session identifier (UUIDv7).
	ID string `json:"id"`

	// UserID is fixed when the session is created.
	UserID string `json:"user_id"`

	// State is the current session state (active or bound).
	State State `json:"state"`

	// PublicKey is the DBSC-bound JWK public key.
	// Nil for plain login sessions; populated after DBSC registration.
	PublicKey json.RawMessage `json:"public_key,omitempty"`

	// Algorithm is the signing algorithm used for DBSC proof (ES256 or RS256).
	Algorithm string `json:"algorithm,omitempty"`

	// Challenge is the current challenge value for the next DBSC refresh.
	Challenge string `json:"challenge,omitempty"`

	// ChallengeExpiresAt is zero while the next challenge has yet to be issued.
	ChallengeExpiresAt time.Time `json:"challenge_expires_at,omitzero"`

	// Cookie is the current authentication credential. Nil for legacy sessions.
	Cookie *CookieCredential `json:"cookie,omitempty"`

	// ExpiresAt is the session expiry time. Nil means no expiration.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`

	// CreatedAt is the time the session was created.
	CreatedAt time.Time `json:"created_at"`
}

// IsBound returns true if the session has been successfully bound to a device via DBSC.
func (s *Session) IsBound() bool {
	return s.State == StateBound
}

// Store is the interface for session persistence backends.
type Store interface {
	// Create persists a new session. Return ErrSessionAlreadyExists on an ID collision.
	Create(ctx context.Context, session *Session) error

	// Get retrieves a session by its ID.
	// Returns ErrSessionNotFound if the session does not exist or has expired.
	Get(ctx context.Context, sessionID string) (*Session, error)

	// GetByUserID retrieves all live sessions belonging to a user.
	GetByUserID(ctx context.Context, userID string) ([]*Session, error)

	// Update replaces an unexpired session only if the stored challenge still
	// matches session.Challenge. Return ErrChallengeChanged on a mismatch.
	// To replace the challenge itself, use UpdateIfChallenge.
	// Return ErrSessionOwnerChanged on an attempt to change UserID.
	Update(ctx context.Context, session *Session) error

	// UpdateIfChallenge replaces an unexpired session atomically if its challenge
	// matches expected. Return ErrChallengeChanged on a mismatch.
	// Return ErrSessionOwnerChanged on an attempt to change UserID.
	UpdateIfChallenge(ctx context.Context, expected string, session *Session) error

	// Delete removes a session by its ID.
	Delete(ctx context.Context, sessionID string) error

	// DeleteByUserID removes all sessions belonging to a user.
	DeleteByUserID(ctx context.Context, userID string) error
}

// --- ID Generation ---

// NewID generates a new UUIDv7 session identifier.
func NewID() string {
	id, err := uuid.NewV7()
	if err != nil {
		// Fallback to v4 if v7 fails (should not happen in practice).
		return uuid.New().String()
	}
	return id.String()
}

// --- Context Helpers ---

type contextKey struct{}

// WithSessionID stores a session ID in the context.
// Typically used by authentication middleware after validating the session.
func WithSessionID(ctx context.Context, sessionID string) context.Context {
	return context.WithValue(ctx, contextKey{}, sessionID)
}

// SessionIDFrom extracts the session ID from the context.
// Returns the session ID and true if found, or empty string and false if not.
func SessionIDFrom(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(contextKey{}).(string)
	return id, ok
}
