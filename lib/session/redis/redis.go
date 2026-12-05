package redis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/redis/rueidis"
	"github.com/snowmerak/dbsc-go/lib/session"
)

// Option configures the Redis session store.
type Option func(*options)

type options struct {
	prefix string
}

// WithPrefix sets a key prefix for all Redis keys.
func WithPrefix(prefix string) Option {
	return func(o *options) {
		o.prefix = prefix
	}
}

// Store is a Redis-backed session store using rueidis.
type Store struct {
	client  rueidis.Client
	opts    options
	pruning atomic.Bool
}

// New creates a new Redis session Store.
func New(client rueidis.Client, opts ...Option) *Store {
	s := &Store{client: client, opts: options{prefix: "dbsc"}}
	for _, opt := range opts {
		opt(&s.opts)
	}
	if s.opts.prefix == "" {
		s.opts.prefix = "dbsc"
	}
	return s
}

func (s *Store) sessionKey(id string) string {
	return s.opts.prefix + ":session:" + id
}

func (s *Store) userKey(userID string) string {
	return s.opts.prefix + ":user:" + userID
}

var deleteUnindexedSession = rueidis.NewLuaScriptNoSha(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("DEL", KEYS[1])
end
return 0
`)

// Create persists a new session to Redis without replacing an existing ID.
func (s *Store) Create(ctx context.Context, sess *session.Session) error {
	data, err := json.Marshal(sess)
	if err != nil {
		return fmt.Errorf("redis session create: marshal: %w", err)
	}
	key := s.sessionKey(sess.ID)
	set := s.client.B().Set().Key(key).Value(string(data)).Nx()
	var cmd rueidis.Completed
	if sess.ExpiresAt != nil {
		ttl := max(time.Until(*sess.ExpiresAt), time.Millisecond)
		cmd = set.Px(ttl).Build()
	} else {
		cmd = set.Build()
	}
	if err := s.client.Do(ctx, cmd).Error(); err != nil {
		if rueidis.IsRedisNil(err) {
			return session.ErrSessionAlreadyExists
		}
		return fmt.Errorf("redis session create: %w", err)
	}

	if err := s.indexSession(ctx, sess); err != nil {
		// Do not remove a session that has changed since this create.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		deleted, rollbackErr := deleteUnindexedSession.Exec(cleanup, s.client, []string{key}, []string{string(data)}).AsInt64()
		if rollbackErr == nil && deleted == 1 {
			rollbackErr = s.removeStaleMember(cleanup, indexMember{ID: sess.ID, UserID: sess.UserID})
		}
		if rollbackErr != nil {
			err = errors.Join(err, fmt.Errorf("redis session create rollback: %w", rollbackErr))
		}
		return err
	}
	s.pruneInBackground()
	return nil
}

// Get retrieves a session by ID from Redis.
func (s *Store) Get(ctx context.Context, sessionID string) (*session.Session, error) {
	resp := s.client.Do(ctx, s.client.B().Get().Key(s.sessionKey(sessionID)).Build())
	if err := resp.Error(); err != nil {
		if rueidis.IsRedisNil(err) {
			return nil, session.ErrSessionNotFound
		}
		return nil, fmt.Errorf("redis session get: %w", err)
	}

	data, err := resp.AsBytes()
	if err != nil {
		return nil, fmt.Errorf("redis session get: bytes: %w", err)
	}

	var sess session.Session
	if err := json.Unmarshal(data, &sess); err != nil {
		return nil, fmt.Errorf("redis session get: unmarshal: %w", err)
	}

	return &sess, nil
}

// GetByUserID retrieves all sessions belonging to a user.
func (s *Store) GetByUserID(ctx context.Context, userID string) ([]*session.Session, error) {
	ids, err := s.client.Do(ctx, s.client.B().Smembers().Key(s.userKey(userID)).Build()).AsStrSlice()
	if err != nil {
		if rueidis.IsRedisNil(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("redis session getByUser: %w", err)
	}

	var sessions []*session.Session
	for _, id := range ids {
		sess, err := s.Get(ctx, id)
		if err != nil && err != session.ErrSessionNotFound {
			return nil, err
		}
		if sess == nil || sess.UserID != userID {
			// Drop expired sessions and stale index entries from older stores.
			s.client.Do(ctx, s.client.B().Srem().Key(s.userKey(userID)).Member(id).Build())
			continue
		}
		sessions = append(sessions, sess)
	}

	return sessions, nil
}

// Update replaces a session if its challenge has not changed since it was read.
func (s *Store) Update(ctx context.Context, sess *session.Session) error {
	var ttlMillis string
	if sess.ExpiresAt != nil {
		ttl := max(time.Until(*sess.ExpiresAt), time.Millisecond)
		ttlMillis = strconv.FormatInt(ttl.Milliseconds(), 10)
	}
	return s.writeIfChallenge(ctx, updateFromSnapshot, sess.Challenge, sess, ttlMillis)
}

const checkChallenge = `
local current = redis.call("GET", KEYS[1])
if not current then
	return 0
end
local record = cjson.decode(current)
local challenge = record.challenge
if challenge == nil or challenge == cjson.null then
	challenge = ""
end
if challenge ~= ARGV[1] then
	return -1
end
if record.user_id ~= ARGV[4] then
	return -2
end
`

var updateFromSnapshot = rueidis.NewLuaScript(checkChallenge + `
if ARGV[3] == "" then
	redis.call("SET", KEYS[1], ARGV[2])
else
	redis.call("SET", KEYS[1], ARGV[2], "PX", ARGV[3])
end
return 1
`)

var updateIfChallenge = rueidis.NewLuaScript(checkChallenge + `
redis.call("SET", KEYS[1], ARGV[2])
if ARGV[3] ~= "" then
	redis.call("PEXPIREAT", KEYS[1], ARGV[3])
end
return 1
`)

// UpdateIfChallenge atomically verifies and replaces the current challenge.
func (s *Store) UpdateIfChallenge(ctx context.Context, expected string, sess *session.Session) error {
	var expiresAt string
	if sess.ExpiresAt != nil {
		expiresAt = strconv.FormatInt(sess.ExpiresAt.UnixMilli(), 10)
	}
	return s.writeIfChallenge(ctx, updateIfChallenge, expected, sess, expiresAt)
}

func (s *Store) writeIfChallenge(ctx context.Context, script *rueidis.Lua, expected string, sess *session.Session, expiry string) error {
	data, err := json.Marshal(sess)
	if err != nil {
		return fmt.Errorf("redis session update: marshal: %w", err)
	}
	if err := s.trackExpiry(ctx, sess); err != nil {
		return err
	}
	result, err := script.Exec(ctx, s.client, []string{s.sessionKey(sess.ID)},
		[]string{expected, string(data), expiry, sess.UserID}).AsInt64()
	if err != nil {
		return fmt.Errorf("redis session update: %w", err)
	}
	switch result {
	case 1:
		return nil
	case 0:
		return session.ErrSessionNotFound
	case -2:
		return session.ErrSessionOwnerChanged
	default:
		return session.ErrChallengeChanged
	}
}

// Delete removes a session by ID from Redis.
func (s *Store) Delete(ctx context.Context, sessionID string) error {
	// Get session first to find userID for cleanup.
	sess, err := s.Get(ctx, sessionID)
	if err != nil {
		if err == session.ErrSessionNotFound {
			return nil
		}
		return err
	}

	cmds := []rueidis.Completed{
		s.client.B().Del().Key(s.sessionKey(sessionID)).Build(),
		s.client.B().Srem().Key(s.userKey(sess.UserID)).Member(sessionID).Build(),
	}

	for _, resp := range s.client.DoMulti(ctx, cmds...) {
		if err := resp.Error(); err != nil {
			return fmt.Errorf("redis session delete: %w", err)
		}
	}

	return nil
}

var deleteIfOwned = rueidis.NewLuaScriptNoSha(`
local current = redis.call("GET", KEYS[1])
if current and cjson.decode(current).user_id == ARGV[1] then
	return redis.call("DEL", KEYS[1])
end
return 0
`)

// DeleteByUserID removes all sessions belonging to a user.
func (s *Store) DeleteByUserID(ctx context.Context, userID string) error {
	ids, err := s.client.Do(ctx, s.client.B().Smembers().Key(s.userKey(userID)).Build()).AsStrSlice()
	if err != nil {
		if rueidis.IsRedisNil(err) {
			return nil
		}
		return fmt.Errorf("redis session deleteByUser: %w", err)
	}

	if len(ids) == 0 {
		return nil
	}

	deletions := make([]rueidis.LuaExec, 0, len(ids))
	for _, id := range ids {
		deletions = append(deletions, rueidis.LuaExec{Keys: []string{s.sessionKey(id)}, Args: []string{userID}})
	}
	for _, resp := range deleteIfOwned.ExecMulti(ctx, s.client, deletions...) {
		if err := resp.Error(); err != nil {
			return fmt.Errorf("redis session deleteByUser: %w", err)
		}
	}

	// Keep sessions created after the snapshot in the user's index.
	// If a deletion failed, leave the index intact so callers can retry.
	if err := s.client.Do(ctx, s.client.B().Srem().Key(s.userKey(userID)).Member(ids...).Build()).Error(); err != nil {
		return fmt.Errorf("redis session deleteByUser: remove index members: %w", err)
	}
	return nil
}
