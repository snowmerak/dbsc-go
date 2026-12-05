package inmemory

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/snowmerak/dbsc-go/lib/session"
)

// Store is an in-memory session store backed by sync.Map.
type Store struct {
	sessions    sync.Map // map[sessionID]*session.Session
	nextCleanup atomic.Int64
}

// New creates a new in-memory session Store.
func New() *Store {
	return &Store{}
}

// Create persists a new session in memory.
func (s *Store) Create(_ context.Context, sess *session.Session) error {
	s.pruneExpired(time.Now())
	if _, exists := s.sessions.LoadOrStore(sess.ID, clone(sess)); exists {
		return session.ErrSessionAlreadyExists
	}
	return nil
}

func (s *Store) pruneExpired(now time.Time) {
	next := s.nextCleanup.Load()
	if now.UnixNano() < next || !s.nextCleanup.CompareAndSwap(next, now.Add(time.Minute).UnixNano()) {
		return
	}

	s.sessions.Range(func(key, value any) bool {
		sess := value.(*session.Session)
		if sess.ExpiresAt != nil && !now.Before(*sess.ExpiresAt) {
			s.sessions.CompareAndDelete(key, sess)
		}
		return true
	})
}

// Get retrieves a session by ID.
// Returns session.ErrSessionNotFound if not found or expired.
func (s *Store) Get(_ context.Context, sessionID string) (*session.Session, error) {
	raw, ok := s.sessions.Load(sessionID)
	if !ok {
		return nil, session.ErrSessionNotFound
	}

	sess := raw.(*session.Session)
	if sess.ExpiresAt != nil && !time.Now().Before(*sess.ExpiresAt) {
		s.sessions.CompareAndDelete(sessionID, sess)
		return nil, session.ErrSessionNotFound
	}

	return clone(sess), nil
}

// GetByUserID retrieves all non-expired sessions belonging to a user.
func (s *Store) GetByUserID(_ context.Context, userID string) ([]*session.Session, error) {
	var result []*session.Session
	now := time.Now()

	s.sessions.Range(func(_, value any) bool {
		sess := value.(*session.Session)
		if sess.UserID != userID {
			return true
		}
		if sess.ExpiresAt != nil && !now.Before(*sess.ExpiresAt) {
			s.sessions.CompareAndDelete(sess.ID, sess)
			return true
		}
		result = append(result, clone(sess))
		return true
	})

	return result, nil
}

// Update replaces a session if its challenge has not changed since it was read.
func (s *Store) Update(ctx context.Context, sess *session.Session) error {
	return s.UpdateIfChallenge(ctx, sess.Challenge, sess)
}

// UpdateIfChallenge atomically verifies and replaces the current challenge.
func (s *Store) UpdateIfChallenge(_ context.Context, expected string, next *session.Session) error {
	for {
		raw, ok := s.sessions.Load(next.ID)
		if !ok {
			return session.ErrSessionNotFound
		}
		current := raw.(*session.Session)
		if current.ExpiresAt != nil && !time.Now().Before(*current.ExpiresAt) {
			return session.ErrSessionNotFound
		}
		if current.Challenge != expected {
			return session.ErrChallengeChanged
		}
		if current.UserID != next.UserID {
			return session.ErrSessionOwnerChanged
		}
		if s.sessions.CompareAndSwap(next.ID, current, clone(next)) {
			return nil
		}
	}
}

// Store entries are immutable snapshots shared by concurrent readers.
func clone(sess *session.Session) *session.Session {
	copy := *sess
	copy.PublicKey = slices.Clone(sess.PublicKey)
	if sess.Cookie != nil {
		cookie := *sess.Cookie
		copy.Cookie = &cookie
	}
	if sess.ExpiresAt != nil {
		expiresAt := *sess.ExpiresAt
		copy.ExpiresAt = &expiresAt
	}
	return &copy
}

// Delete removes a session by ID.
func (s *Store) Delete(_ context.Context, sessionID string) error {
	s.sessions.Delete(sessionID)
	return nil
}

// DeleteByUserID removes all sessions belonging to a user.
func (s *Store) DeleteByUserID(_ context.Context, userID string) error {
	s.sessions.Range(func(key, value any) bool {
		sess := value.(*session.Session)
		if sess.UserID == userID {
			s.sessions.Delete(key)
		}
		return true
	})
	return nil
}
