package redis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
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

// WithPrefix sets the key prefix. In Redis Cluster it must include a nonempty
// hash tag, such as "{dbsc}", so the session and its indexes share a slot.
func WithPrefix(prefix string) Option {
	return func(o *options) {
		o.prefix = prefix
	}
}

// Store is a Redis-backed session store using rueidis.
type Store struct {
	client    rueidis.Client
	opts      options
	layoutErr error
	pruning   atomic.Bool
}

// New creates a new Redis session Store.
func New(client rueidis.Client, opts ...Option) *Store {
	s := &Store{client: client}
	for _, opt := range opts {
		opt(&s.opts)
	}
	if s.opts.prefix == "" {
		s.opts.prefix = "dbsc"
	}
	if client.Mode() == rueidis.ClientModeCluster && !hasHashTag(s.opts.prefix) {
		s.layoutErr = errors.New("redis session: Cluster requires WithPrefix with a nonempty Redis hash tag")
	}
	return s
}

func hasHashTag(prefix string) bool {
	_, suffix, open := strings.Cut(prefix, "{")
	tag, _, closed := strings.Cut(suffix, "}")
	return open && closed && tag != ""
}

func (s *Store) sessionKey(id string) string {
	return s.opts.prefix + ":session:" + id
}

func (s *Store) userKey(userID string) string {
	return s.opts.prefix + ":user:" + userID
}

func (s *Store) sessionKeys(id, userID string) []string {
	return []string{s.sessionKey(id), s.userKey(userID), s.expiryIndexKey()}
}

const checkIndexTypes = `
local userType = redis.call("TYPE", KEYS[2]).ok
local expiryType = redis.call("TYPE", KEYS[3]).ok
if (userType ~= "none" and userType ~= "set") or
   (expiryType ~= "none" and expiryType ~= "zset") then
	return redis.error_reply("invalid DBSC index key type")
end
`

var writeSession = rueidis.NewLuaScript(`
local current = redis.call("GET", KEYS[1])
if ARGV[1] == "create" then
	if current then
		return -3
	end
else
	if not current then
		return 0
	end
	local record = cjson.decode(current)
	local challenge = record.challenge
	if challenge == nil or challenge == cjson.null then
		challenge = ""
	end
	if challenge ~= ARGV[2] then
		return -1
	end
	if record.user_id ~= ARGV[3] then
		return -2
	end
end
` + checkIndexTypes + `
if ARGV[5] == "" then
	redis.call("SET", KEYS[1], ARGV[4])
	redis.call("ZREM", KEYS[3], ARGV[7])
else
	redis.call("SET", KEYS[1], ARGV[4], "PXAT", ARGV[5])
	redis.call("ZADD", KEYS[3], ARGV[5], ARGV[7])
end
redis.call("SADD", KEYS[2], ARGV[6])
return 1
`)

// Create persists a new session and its indexes without replacing an existing ID.
func (s *Store) Create(ctx context.Context, sess *session.Session) error {
	if err := s.write(ctx, "create", "", sess); err != nil {
		return err
	}
	s.pruneInBackground()
	return nil
}

// Get retrieves a live session by ID from Redis.
func (s *Store) Get(ctx context.Context, sessionID string) (*session.Session, error) {
	resp := s.client.Do(ctx, s.client.B().Get().Key(s.sessionKey(sessionID)).Build())
	data, err := resp.AsBytes()
	if rueidis.IsRedisNil(err) {
		return nil, session.ErrSessionNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("redis session get: %w", err)
	}
	var sess session.Session
	if err := json.Unmarshal(data, &sess); err != nil {
		return nil, fmt.Errorf("redis session get: unmarshal: %w", err)
	}
	if sess.ExpiresAt != nil && !time.Now().Before(*sess.ExpiresAt) {
		return nil, session.ErrSessionNotFound
	}
	return &sess, nil
}

// GetByUserID retrieves all live sessions belonging to a user.
func (s *Store) GetByUserID(ctx context.Context, userID string) ([]*session.Session, error) {
	ids, err := s.userSessions(ctx, userID)
	if err != nil {
		return nil, err
	}
	var sessions []*session.Session
	for _, id := range ids {
		sess, err := s.Get(ctx, id)
		if err != nil && err != session.ErrSessionNotFound {
			return nil, err
		}
		if sess == nil || sess.UserID != userID {
			if err := s.reconcileMember(ctx, indexMember{ID: id, UserID: userID}); err != nil {
				return nil, err
			}
			continue
		}
		sessions = append(sessions, sess)
	}
	return sessions, nil
}

func (s *Store) userSessions(ctx context.Context, userID string) ([]string, error) {
	ids, err := s.client.Do(ctx, s.client.B().Smembers().Key(s.userKey(userID)).Build()).AsStrSlice()
	if err != nil && !rueidis.IsRedisNil(err) {
		return nil, fmt.Errorf("redis session index: list members: %w", err)
	}
	return ids, nil
}

// Update replaces a session if its challenge has not changed since it was read.
func (s *Store) Update(ctx context.Context, sess *session.Session) error {
	return s.UpdateIfChallenge(ctx, sess.Challenge, sess)
}

// UpdateIfChallenge atomically verifies and replaces the current challenge and its index entries.
func (s *Store) UpdateIfChallenge(ctx context.Context, expected string, sess *session.Session) error {
	return s.write(ctx, "update", expected, sess)
}

func (s *Store) write(ctx context.Context, action, expected string, sess *session.Session) error {
	if s.layoutErr != nil {
		return s.layoutErr
	}
	data, err := json.Marshal(sess)
	if err != nil {
		return fmt.Errorf("redis session write: marshal: %w", err)
	}
	var expiry string
	if sess.ExpiresAt != nil {
		expiry = strconv.FormatInt(max(sess.ExpiresAt.UnixMilli(), 1), 10)
	}
	member := indexMember{ID: sess.ID, UserID: sess.UserID}
	result, err := writeSession.Exec(ctx, s.client, s.sessionKeys(sess.ID, sess.UserID),
		[]string{action, expected, sess.UserID, string(data), expiry, sess.ID, member.encode()}).AsInt64()
	if err != nil {
		return fmt.Errorf("redis session write: %w", err)
	}
	switch result {
	case 1:
		return nil
	case 0:
		return session.ErrSessionNotFound
	case -1:
		return session.ErrChallengeChanged
	case -2:
		return session.ErrSessionOwnerChanged
	case -3:
		return session.ErrSessionAlreadyExists
	default:
		return fmt.Errorf("redis session write: unexpected result %d", result)
	}
}

var deleteIfOwned = rueidis.NewLuaScript(`
local current = redis.call("GET", KEYS[1])
` + checkIndexTypes + `
if current and cjson.decode(current).user_id == ARGV[1] then
	redis.call("DEL", KEYS[1])
end
redis.call("SREM", KEYS[2], ARGV[2])
redis.call("ZREM", KEYS[3], ARGV[3])
return 1
`)

// Delete removes a session by ID and clears its index entries.
func (s *Store) Delete(ctx context.Context, sessionID string) error {
	if s.layoutErr != nil {
		return s.layoutErr
	}
	sess, err := s.Get(ctx, sessionID)
	if err == session.ErrSessionNotFound {
		return nil
	}
	if err != nil {
		return err
	}
	member := indexMember{ID: sessionID, UserID: sess.UserID}
	if err := deleteIfOwned.Exec(ctx, s.client, s.sessionKeys(member.ID, member.UserID), member.deleteArgs()).Error(); err != nil {
		return fmt.Errorf("redis session delete: %w", err)
	}
	return nil
}

// DeleteByUserID removes the user's sessions from the membership snapshot.
func (s *Store) DeleteByUserID(ctx context.Context, userID string) error {
	if s.layoutErr != nil {
		return s.layoutErr
	}
	ids, err := s.userSessions(ctx, userID)
	if err != nil {
		return err
	}
	deletions := make([]rueidis.LuaExec, 0, len(ids))
	for _, id := range ids {
		member := indexMember{ID: id, UserID: userID}
		deletions = append(deletions, rueidis.LuaExec{Keys: s.sessionKeys(id, userID), Args: member.deleteArgs()})
	}
	for _, resp := range deleteIfOwned.ExecMulti(ctx, s.client, deletions...) {
		if err := resp.Error(); err != nil {
			return fmt.Errorf("redis session deleteByUser: %w", err)
		}
	}
	return nil
}
