package inmemory

import (
	"context"
	"sync"
	"time"

	"github.com/snowmerak/dbsc-go/lib/session"
)

// Store is an in-memory session store backed by sync.Map.
type Store struct {
	sessions sync.Map // map[sessionID]*session.Session
}

// New creates a new in-memory session Store.
func New() *Store {
	return &Store{}
}

// Create persists a new session in memory.
func (s *Store) Create(_ context.Context, sess *session.Session) error {
	s.sessions.Store(sess.ID, sess)
	return nil
}

// Get retrieves a session by ID.
// Returns session.ErrSessionNotFound if not found or expired.
func (s *Store) Get(_ context.Context, sessionID string) (*session.Session, error) {
	raw, ok := s.sessions.Load(sessionID)
	if !ok {
		return nil, session.ErrSessionNotFound
	}

	sess := raw.(*session.Session)
	if sess.ExpiresAt != nil && time.Now().After(*sess.ExpiresAt) {
		s.sessions.Delete(sessionID)
		return nil, session.ErrSessionNotFound
	}

	return sess, nil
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
		if sess.ExpiresAt != nil && now.After(*sess.ExpiresAt) {
			s.sessions.Delete(sess.ID)
			return true
		}
		result = append(result, sess)
		return true
	})

	return result, nil
}

// Update replaces an existing session in memory.
func (s *Store) Update(_ context.Context, sess *session.Session) error {
	if _, ok := s.sessions.Load(sess.ID); !ok {
		return session.ErrSessionNotFound
	}
	s.sessions.Store(sess.ID, sess)
	return nil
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
