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

func (m indexMember) encode() string {
	// Both fields are strings, which encoding/json always marshals.
	data, _ := json.Marshal(m)
	return string(data)
}

func (m indexMember) deleteArgs() []string {
	return []string{m.UserID, m.ID, m.encode()}
}

func (s *Store) expiryIndexKey() string {
	return s.opts.prefix + ":user-index-expiry"
}

// Recheck the authoritative record and its TTL in the same operation as index
// repair. This also handles a recreated ID or an expiry extended by a refresh.
var reconcileUserMember = rueidis.NewLuaScript(`
local current = redis.call("GET", KEYS[1])
` + checkIndexTypes + `
if current and cjson.decode(current).user_id == ARGV[1] then
	local ttl = redis.call("PTTL", KEYS[1])
	redis.call("SADD", KEYS[2], ARGV[2])
	if ttl >= 0 then
		local now = redis.call("TIME")
		local deadline = tonumber(now[1]) * 1000 + math.floor(tonumber(now[2]) / 1000) + math.max(ttl, 1)
		redis.call("ZADD", KEYS[3], deadline, ARGV[3])
	else
		redis.call("ZREM", KEYS[3], ARGV[3])
	end
else
	redis.call("SREM", KEYS[2], ARGV[2])
	redis.call("ZREM", KEYS[3], ARGV[3])
end
return 1
`)

func (s *Store) reconcileMember(ctx context.Context, member indexMember) error {
	if s.layoutErr != nil {
		return s.layoutErr
	}
	if err := reconcileUserMember.Exec(ctx, s.client, s.sessionKeys(member.ID, member.UserID), member.deleteArgs()).Error(); err != nil {
		return fmt.Errorf("redis session index: reconcile member: %w", err)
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

		// Failed entries stay in the queue for the next cleanup attempt.
		_ = s.PruneExpiredIndexes(ctx)
	}()
}

// PruneExpiredIndexes processes a bounded batch of due membership expirations.
func (s *Store) PruneExpiredIndexes(ctx context.Context) error {
	if s.layoutErr != nil {
		return s.layoutErr
	}
	now := strconv.FormatInt(time.Now().UnixMilli(), 10)
	entries, err := s.client.Do(ctx, s.client.B().Zrangebyscore().Key(s.expiryIndexKey()).
		Min("-inf").Max(now).Limit(0, indexCleanupBatch).Build()).AsStrSlice()
	if err != nil {
		return fmt.Errorf("redis session index: find expired entries: %w", err)
	}
	for _, entry := range entries {
		var member indexMember
		if err := json.Unmarshal([]byte(entry), &member); err != nil {
			return fmt.Errorf("redis session index: decode expiry member: %w", err)
		}
		if err := s.reconcileMember(ctx, member); err != nil {
			return err
		}
	}
	return nil
}

// RebuildUserIndex restores membership from live session records and removes
// stale membership. It is safe to restart. Run it through completion before
// relying on account-wide revocation following an upgrade from a legacy store.
func (s *Store) RebuildUserIndex(ctx context.Context) error {
	if s.layoutErr != nil {
		return s.layoutErr
	}
	if err := s.scanKeys(ctx, s.sessionKey(""), func(id string) error {
		sess, err := s.Get(ctx, id)
		if err == session.ErrSessionNotFound {
			return nil
		}
		if err != nil {
			return err
		}
		return s.reconcileMember(ctx, indexMember{ID: id, UserID: sess.UserID})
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
				if err := s.reconcileMember(ctx, indexMember{ID: id, UserID: userID}); err != nil {
					return err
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
