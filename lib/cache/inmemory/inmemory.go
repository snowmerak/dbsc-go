package inmemory

import (
	"context"
	"sync"
	"time"

	"github.com/snowmerak/dbsc-go/lib/cache"
)

type entry[V any] struct {
	Value     V
	ExpiresAt time.Time
	HasTTL    bool
}

// Cache is an in-memory cache backed by sync.Map.
type Cache[V any] struct {
	store sync.Map
}

// New creates a new in-memory Cache.
func New[V any]() *Cache[V] {
	return &Cache[V]{}
}

// Get retrieves a value by key.
// Returns cache.ErrNotFound if the key does not exist or has expired.
func (c *Cache[V]) Get(_ context.Context, key string) (V, error) {
	raw, ok := c.store.Load(key)
	if !ok {
		var zero V
		return zero, cache.ErrNotFound
	}

	e := raw.(entry[V])

	if e.HasTTL && time.Now().After(e.ExpiresAt) {
		c.store.Delete(key)
		var zero V
		return zero, cache.ErrNotFound
	}

	return e.Value, nil
}

// Set stores a value with the given key and TTL.
// If ttl is 0, the entry does not expire.
func (c *Cache[V]) Set(_ context.Context, key string, value V, ttl time.Duration) error {
	e := entry[V]{
		Value: value,
	}
	if ttl > 0 {
		e.HasTTL = true
		e.ExpiresAt = time.Now().Add(ttl)
	}
	c.store.Store(key, e)
	return nil
}

// Delete removes a value by key.
func (c *Cache[V]) Delete(_ context.Context, key string) error {
	c.store.Delete(key)
	return nil
}
