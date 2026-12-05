package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	sqlite3 "modernc.org/sqlite"

	"github.com/snowmerak/dbsc-go/lib/session"
)

const createTableSQL = `
CREATE TABLE IF NOT EXISTS sessions (
	id         TEXT PRIMARY KEY,
	user_id    TEXT NOT NULL,
	state      TEXT NOT NULL DEFAULT 'active',
	public_key TEXT,
	algorithm  TEXT,
	challenge  TEXT,
	challenge_expires_at TEXT,
	cookie     TEXT,
	expires_at DATETIME,
	created_at DATETIME NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
`

// Evaluate the deadline when SQLite executes the statement, after any wait
// for a write lock. This also preserves the precision of legacy timestamps.
func init() {
	sqlite3.MustRegisterScalarFunction("dbsc_session_unexpired", 1,
		func(_ *sqlite3.FunctionContext, args []driver.Value) (driver.Value, error) {
			if args[0] == nil {
				return true, nil
			}
			value, ok := args[0].(string)
			if !ok {
				return nil, fmt.Errorf("sqlite session deadline: unexpected type %T", args[0])
			}
			deadline, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				return nil, fmt.Errorf("sqlite session deadline: %w", err)
			}
			return time.Now().Before(deadline), nil
		})
}

// Store is a SQLite-backed session store using modernc.org/sqlite.
type Store struct {
	db          *sql.DB
	nextCleanup atomic.Int64
}

// New creates a new SQLite session Store.
// The dsn is a SQLite connection string (e.g., "file:sessions.db" or ":memory:").
// It automatically creates the sessions table if it does not exist.
func New(dsn string) (*Store, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlite session: open: %w", err)
	}

	// A private in-memory database belongs to the connection that opened it.
	if dsn == "" || dsn == ":memory:" || strings.HasPrefix(dsn, "file::memory:") {
		db.SetMaxOpenConns(1)
	}
	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite session: migrate: %w", err)
	}

	return &Store{db: db}, nil
}

func migrate(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(createTableSQL); err != nil {
		return err
	}
	for _, column := range []string{"cookie", "challenge_expires_at"} {
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS (
			SELECT 1 FROM pragma_table_info('sessions') WHERE name = ?
		)`, column).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if _, err := tx.Exec(`ALTER TABLE sessions ADD COLUMN ` + column + ` TEXT`); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// Close closes the underlying database connection.
func (s *Store) Close() error {
	return s.db.Close()
}

// Create persists a new session.
func (s *Store) Create(ctx context.Context, sess *session.Session) error {
	if err := s.pruneExpired(ctx, time.Now()); err != nil {
		return err
	}
	publicKey := nullableJSON(sess.PublicKey)
	cookie, err := json.Marshal(sess.Cookie)
	if err != nil {
		return fmt.Errorf("sqlite session cookie: %w", err)
	}

	var expiresAt *string
	if sess.ExpiresAt != nil {
		t := sess.ExpiresAt.UTC().Format(time.RFC3339Nano)
		expiresAt = &t
	}

	result, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (id, user_id, state, public_key, algorithm, challenge, challenge_expires_at, cookie, expires_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO NOTHING`,
		sess.ID, sess.UserID, string(sess.State),
		publicKey, sess.Algorithm, sess.Challenge, challengeDeadline(sess), string(cookie),
		expiresAt, sess.CreatedAt.UTC().Format(time.RFC3339),
	)
	if err != nil {
		return fmt.Errorf("sqlite session create: %w", err)
	}
	added, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("sqlite session create: rows affected: %w", err)
	}
	if added == 0 {
		return session.ErrSessionAlreadyExists
	}
	return nil
}

func (s *Store) pruneExpired(ctx context.Context, now time.Time) error {
	next := s.nextCleanup.Load()
	scheduled := now.Add(time.Minute).UnixNano()
	if now.UnixNano() < next || !s.nextCleanup.CompareAndSwap(next, scheduled) {
		return nil
	}

	// A second prefix compares before every UTC timestamp within that second,
	// including records written without fractional seconds.
	cutoff := now.UTC().Format("2006-01-02T15:04:05")
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < ?`, cutoff); err != nil {
		s.nextCleanup.CompareAndSwap(scheduled, next)
		return fmt.Errorf("sqlite session cleanup: %w", err)
	}
	return nil
}

// Get retrieves a session by ID.
func (s *Store) Get(ctx context.Context, sessionID string) (*session.Session, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, user_id, state, public_key, algorithm, challenge, challenge_expires_at, cookie, expires_at, created_at
		 FROM sessions WHERE id = ?`, sessionID)

	sess, err := scanSession(row)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, session.ErrSessionNotFound
		}
		return nil, fmt.Errorf("sqlite session get: %w", err)
	}

	if sess.ExpiresAt != nil && !time.Now().Before(*sess.ExpiresAt) {
		_ = s.deleteExpired(ctx, sessionID)
		return nil, session.ErrSessionNotFound
	}

	return sess, nil
}

// GetByUserID retrieves all non-expired sessions belonging to a user.
func (s *Store) GetByUserID(ctx context.Context, userID string) ([]*session.Session, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, user_id, state, public_key, algorithm, challenge, challenge_expires_at, cookie, expires_at, created_at
		 FROM sessions WHERE user_id = ?`, userID)
	if err != nil {
		return nil, fmt.Errorf("sqlite session getByUser: %w", err)
	}
	defer func() { _ = rows.Close() }()

	now := time.Now()
	var sessions []*session.Session
	var expiredIDs []string

	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, fmt.Errorf("sqlite session getByUser: scan: %w", err)
		}
		if sess.ExpiresAt != nil && !now.Before(*sess.ExpiresAt) {
			expiredIDs = append(expiredIDs, sess.ID)
			continue
		}
		sessions = append(sessions, sess)
	}

	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, id := range expiredIDs {
		_ = s.deleteExpired(ctx, id)
	}
	return sessions, nil
}

// Update replaces a session if its challenge has not changed since it was read.
func (s *Store) Update(ctx context.Context, sess *session.Session) error {
	return s.UpdateIfChallenge(ctx, sess.Challenge, sess)
}

// UpdateIfChallenge atomically verifies and replaces the current challenge.
func (s *Store) UpdateIfChallenge(ctx context.Context, expected string, sess *session.Session) error {
	cookie, err := json.Marshal(sess.Cookie)
	if err != nil {
		return fmt.Errorf("sqlite session cookie: %w", err)
	}
	var expiresAt *string
	if sess.ExpiresAt != nil {
		value := sess.ExpiresAt.UTC().Format(time.RFC3339Nano)
		expiresAt = &value
	}

	result, err := s.db.ExecContext(ctx,
		`UPDATE sessions SET state=?, public_key=?, algorithm=?, challenge=?, challenge_expires_at=?, cookie=?, expires_at=?
		 WHERE id=? AND user_id=? AND COALESCE(challenge, '')=? AND dbsc_session_unexpired(expires_at)`,
		string(sess.State), nullableJSON(sess.PublicKey), sess.Algorithm,
		sess.Challenge, challengeDeadline(sess), string(cookie), expiresAt, sess.ID, sess.UserID,
		expected,
	)
	if err != nil {
		return fmt.Errorf("sqlite session update: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("sqlite session update: rows affected: %w", err)
	}
	if count != 0 {
		return nil
	}
	current, err := s.Get(ctx, sess.ID)
	if err != nil {
		return err
	}
	if current.Challenge == expected && current.UserID != sess.UserID {
		return session.ErrSessionOwnerChanged
	}
	return session.ErrChallengeChanged
}

func (s *Store) deleteExpired(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id=? AND NOT dbsc_session_unexpired(expires_at)`, id)
	return err
}

// Delete removes a session by ID.
func (s *Store) Delete(ctx context.Context, sessionID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id=?`, sessionID)
	if err != nil {
		return fmt.Errorf("sqlite session delete: %w", err)
	}
	return nil
}

// DeleteByUserID removes all sessions belonging to a user.
func (s *Store) DeleteByUserID(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=?`, userID)
	if err != nil {
		return fmt.Errorf("sqlite session deleteByUser: %w", err)
	}
	return nil
}

// --- Helpers ---

func challengeDeadline(sess *session.Session) *string {
	if sess.ChallengeExpiresAt.IsZero() {
		return nil
	}
	deadline := sess.ChallengeExpiresAt.UTC().Format(time.RFC3339Nano)
	return &deadline
}

func nullableJSON(data json.RawMessage) *string {
	if len(data) == 0 {
		return nil
	}
	s := string(data)
	return &s
}

type scannable interface {
	Scan(dest ...any) error
}

func scanSession(row scannable) (*session.Session, error) {
	var sess session.Session
	var state string
	var publicKey, algorithm, challenge, challengeExpiresAt, cookie, expiresAt, createdAt *string

	err := row.Scan(&sess.ID, &sess.UserID, &state,
		&publicKey, &algorithm, &challenge, &challengeExpiresAt, &cookie, &expiresAt, &createdAt)
	if err != nil {
		return nil, err
	}

	return populateSession(&sess, state, publicKey, algorithm, challenge, challengeExpiresAt, cookie, expiresAt, createdAt)
}

func populateSession(sess *session.Session, state string,
	publicKey, algorithm, challenge, challengeExpiresAt, cookie, expiresAt, createdAt *string) (*session.Session, error) {

	sess.State = session.State(state)

	if cookie != nil {
		if err := json.Unmarshal([]byte(*cookie), &sess.Cookie); err != nil {
			return nil, fmt.Errorf("parse cookie credential: %w", err)
		}
	}

	if publicKey != nil {
		sess.PublicKey = json.RawMessage(*publicKey)
	}
	if algorithm != nil {
		sess.Algorithm = *algorithm
	}
	if challenge != nil {
		sess.Challenge = *challenge
	}
	if challengeExpiresAt != nil {
		deadline, err := time.Parse(time.RFC3339Nano, *challengeExpiresAt)
		if err != nil {
			return nil, fmt.Errorf("parse challenge_expires_at: %w", err)
		}
		sess.ChallengeExpiresAt = deadline
	}
	if expiresAt != nil {
		t, err := time.Parse(time.RFC3339Nano, *expiresAt)
		if err != nil {
			return nil, fmt.Errorf("parse expires_at: %w", err)
		}
		sess.ExpiresAt = &t
	}
	if createdAt != nil {
		t, err := time.Parse(time.RFC3339, *createdAt)
		if err != nil {
			return nil, fmt.Errorf("parse created_at: %w", err)
		}
		sess.CreatedAt = t
	}

	return sess, nil
}
