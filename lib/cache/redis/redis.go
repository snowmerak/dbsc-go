package redis

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/redis/rueidis"
	"github.com/snowmerak/dbsc-go/lib/cache"
)

// Option configures the Redis cache.
type Option func(*options)

type options struct {
	prefix string
}

// WithPrefix sets a key prefix for all Redis operations.
func WithPrefix(prefix string) Option {
	return func(o *options) {
		o.prefix = prefix
	}
}

// Cache is a Redis-backed cache using the rueidis client.
type Cache[V any] struct {
	client rueidis.Client
	opts   options
}

// New creates a new Redis Cache.
func New[V any](client rueidis.Client, opts ...Option) *Cache[V] {
	c := &Cache[V]{
		client: client,
	}
	for _, opt := range opts {
		opt(&c.opts)
	}
	return c
}

func (c *Cache[V]) key(key string) string {
	if c.opts.prefix != "" {
		return c.opts.prefix + ":" + key
	}
	return key
}

// Get retrieves a value by key from Redis.
// Returns cache.ErrNotFound if the key does not exist.
func (c *Cache[V]) Get(ctx context.Context, key string) (V, error) {
	var zero V

	resp := c.client.Do(ctx, c.client.B().Get().Key(c.key(key)).Build())
	if err := resp.Error(); err != nil {
		if rueidis.IsRedisNil(err) {
			return zero, cache.ErrNotFound
		}
		return zero, fmt.Errorf("redis get: %w", err)
	}

	data, err := resp.AsBytes()
	if err != nil {
		return zero, fmt.Errorf("redis get: reading bytes: %w", err)
	}

	var value V
	if err := json.Unmarshal(data, &value); err != nil {
		return zero, fmt.Errorf("redis get: unmarshal: %w", err)
	}

	return value, nil
}

// Set stores a value with the given key and TTL in Redis.
// If ttl is 0, the key does not expire.
func (c *Cache[V]) Set(ctx context.Context, key string, value V, ttl time.Duration) error {
	data, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("redis set: marshal: %w", err)
	}

	k := c.key(key)

	var cmd rueidis.Completed
	if ttl > 0 {
		cmd = c.client.B().Set().Key(k).Value(string(data)).Ex(ttl).Build()
	} else {
		cmd = c.client.B().Set().Key(k).Value(string(data)).Build()
	}

	if err := c.client.Do(ctx, cmd).Error(); err != nil {
		return fmt.Errorf("redis set: %w", err)
	}

	return nil
}

// Delete removes a value by key from Redis.
func (c *Cache[V]) Delete(ctx context.Context, key string) error {
	if err := c.client.Do(ctx, c.client.B().Del().Key(c.key(key)).Build()).Error(); err != nil {
		return fmt.Errorf("redis del: %w", err)
	}
	return nil
}
