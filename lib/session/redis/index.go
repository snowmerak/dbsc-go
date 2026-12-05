package redis

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/redis/rueidis"
	"github.com/snowmerak/dbsc-go/lib/session"
)

const indexCleanupBatch = 64

type indexMember struct {
	ID     string
	UserID string
}

func (s *Store) expiryIndexKey() string {
	return s.opts.prefix + ":user-index-expiry"
}

func (s *Store) indexSession(ctx context.Context, sess *session.Session) error {
	if err := s.client.Do(ctx, s.client.B().Sadd().Key(s.userKey(sess.UserID)).Member(sess.ID).Build()).Error(); err != nil {
		return fmt.Errorf("redis session index: add member: %w", err)
	}
	// Queue cleanup after membership exists so a concurrent prune cannot
	// finish the new entry before it can remove the membership.
	return s.trackExpiry(ctx, sess)
}

func (s *Store) trackExpiry(ctx context.Context, sess *session.Session) error {
	if sess.ExpiresAt == nil {
		return nil
	}
	member, err := json.Marshal(indexMember{ID: sess.ID, UserID: sess.UserID})
	if err != nil {
		return err
	}
	score := float64(max(sess.ExpiresAt.UnixMilli(), time.Now().UnixMilli()+1))
	if err := s.client.Do(ctx, s.client.B().Zadd().Key(s.expiryIndexKey()).
		ScoreMember().ScoreMember(score, string(member)).Build()).Error(); err != nil {
		return fmt.Errorf("redis session index: track expiry: %w", err)
	}
	return nil
}

func (s *Store) pruneInBackground() {
	if !s.pruning.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer s.pruning.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		// Leave failed entries queued for a later cleanup attempt.
		_ = s.PruneExpiredIndexes(ctx)
	}()
}

// PruneExpiredIndexes processes a bounded batch of due membership expirations.
// It checks the stored session because successful refresh can extend its lifetime.
func (s *Store) PruneExpiredIndexes(ctx context.Context) error {
	now := time.Now()
	key := s.expiryIndexKey()
	entries, err := s.client.Do(ctx, s.client.B().Zrangebyscore().Key(key).
		Min("-inf").Max(strconv.FormatInt(now.UnixMilli(), 10)).
		Withscores().Limit(0, indexCleanupBatch).Build()).AsZScores()
	if err != nil {
		return fmt.Errorf("redis session index: find expired entries: %w", err)
	}

	for _, entry := range entries {
		var member indexMember
		if err := json.Unmarshal([]byte(entry.Member), &member); err != nil {
			return fmt.Errorf("redis session index: decode expiry member: %w", err)
		}
		current, err := s.Get(ctx, member.ID)
		if err != nil && err != session.ErrSessionNotFound {
			return err
		}
		var next string
		switch {
		case current == nil || current.UserID != member.UserID:
			if err := s.removeStaleMember(ctx, member); err != nil {
				return err
			}
		case current.ExpiresAt != nil:
			// Redis may still have the key briefly after the stored deadline.
			next = strconv.FormatInt(max(current.ExpiresAt.UnixMilli(), now.Add(time.Second).UnixMilli()), 10)
		}

		if err := finishIndexExpiry.Exec(ctx, s.client, []string{key},
			[]string{entry.Member, strconv.FormatFloat(entry.Score, 'f', -1, 64), next}).Error(); err != nil {
			return fmt.Errorf("redis session index: finish expiry cleanup: %w", err)
		}
	}
	return nil
}

var finishIndexExpiry = rueidis.NewLuaScriptNoSha(`
local score = redis.call("ZSCORE", KEYS[1], ARGV[1])
if not score or tonumber(score) ~= tonumber(ARGV[2]) then
	return 0
end
if ARGV[3] == "" then
	return redis.call("ZREM", KEYS[1], ARGV[1])
end
return redis.call("ZADD", KEYS[1], ARGV[3], ARGV[1])
`)

func (s *Store) removeStaleMember(ctx context.Context, member indexMember) error {
	if err := s.client.Do(ctx, s.client.B().Srem().Key(s.userKey(member.UserID)).
		Member(member.ID).Build()).Error(); err != nil {
		return fmt.Errorf("redis session index: remove member: %w", err)
	}

	// Preserve membership if the ID was recreated while cleanup was in progress.
	current, err := s.Get(ctx, member.ID)
	if err == session.ErrSessionNotFound {
		return nil
	}
	if err != nil {
		return err
	}
	if current.UserID == member.UserID {
		return s.indexSession(ctx, current)
	}
	return nil
}

// RebuildUserIndex repairs indexes written by older stores. Run it before relying
// on user-wide revocation during an upgrade. It can be restarted after an error.
func (s *Store) RebuildUserIndex(ctx context.Context) error {
	if err := s.scanKeys(ctx, s.sessionKey(""), func(id string) error {
		sess, err := s.Get(ctx, id)
		if err == session.ErrSessionNotFound {
			return nil
		}
		if err != nil {
			return err
		}
		return s.indexSession(ctx, sess)
	}); err != nil {
		return err
	}
	return s.scanKeys(ctx, s.userKey(""), func(userID string) error {
		var cursor uint64
		for {
			page, err := s.client.Do(ctx, s.client.B().Sscan().Key(s.userKey(userID)).
				Cursor(cursor).Count(indexCleanupBatch).Build()).AsScanEntry()
			if err != nil {
				return fmt.Errorf("redis session index: scan user members: %w", err)
			}
			for _, id := range page.Elements {
				sess, err := s.Get(ctx, id)
				if err != nil && err != session.ErrSessionNotFound {
					return err
				}
				if sess == nil || sess.UserID != userID {
					if err := s.removeStaleMember(ctx, indexMember{ID: id, UserID: userID}); err != nil {
						return err
					}
				}
			}
			if page.Cursor == 0 {
				return nil
			}
			cursor = page.Cursor
		}
	})
}

var escapeRedisPattern = strings.NewReplacer("\\", "\\\\", "*", "\\*", "?", "\\?", "[", "\\[", "]", "\\]")

func (s *Store) scanKeys(ctx context.Context, prefix string, visit func(string) error) error {
	pattern := escapeRedisPattern.Replace(prefix) + "*"
	for _, node := range s.client.Nodes() {
		var cursor uint64
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			page, err := node.Do(ctx, node.B().Scan().Cursor(cursor).Match(pattern).Count(indexCleanupBatch).Build()).AsScanEntry()
			if err != nil {
				return fmt.Errorf("redis session index: scan keys: %w", err)
			}
			for _, key := range page.Elements {
				if id, ok := strings.CutPrefix(key, prefix); ok {
					if err := visit(id); err != nil {
						return err
					}
				}
			}
			if page.Cursor == 0 {
				break
			}
			cursor = page.Cursor
		}
	}
	return nil
}
