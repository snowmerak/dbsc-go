package redis

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/redis/rueidis"
	"github.com/snowmerak/dbsc-go/lib/session"
)

func newRedisTestStore(t *testing.T) *Store {
	t.Helper()
	address := os.Getenv("DBSC_TEST_REDIS_ADDRESS")
	if address == "" {
		t.Skip("set DBSC_TEST_REDIS_ADDRESS to run the Redis integration test")
	}
	client, err := rueidis.NewClient(rueidis.ClientOption{InitAddress: []string{address}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)

	return New(client, WithPrefix("{dbsc-store-test:"+session.NewID()+"}"))
}

func TestDeleteByUserIDKeepsConcurrentSessionIndexed(t *testing.T) {
	store := newRedisTestStore(t)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	old := &session.Session{ID: session.NewID(), UserID: "alice"}
	fresh := &session.Session{ID: session.NewID(), UserID: old.UserID}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = store.Delete(cleanupCtx, old.ID)
		_ = store.Delete(cleanupCtx, fresh.ID)
	})
	if err := store.Create(ctx, old); err != nil {
		t.Fatal(err)
	}

	snapshotRead := make(chan struct{})
	resume := make(chan struct{})
	revokingStore := New(&membershipReadBarrier{Client: store.client, read: snapshotRead, resume: resume}, WithPrefix(store.opts.prefix))
	finished := make(chan error, 1)
	go func() {
		finished <- revokingStore.DeleteByUserID(ctx, old.UserID)
	}()

	select {
	case <-snapshotRead:
	case <-ctx.Done():
		t.Fatal("timed out waiting for the revocation snapshot")
	}
	if err := store.Create(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	close(resume)
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for revocation")
	}

	if _, err := store.Get(ctx, old.ID); err != session.ErrSessionNotFound {
		t.Fatalf("previous session lookup returned %v, want not found", err)
	}
	indexed, err := store.GetByUserID(ctx, old.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if len(indexed) != 1 || indexed[0].ID != fresh.ID {
		t.Fatalf("concurrent session lost from the user index: %v", indexed)
	}
	if err := store.DeleteByUserID(ctx, old.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, fresh.ID); err != session.ErrSessionNotFound {
		t.Fatalf("concurrent session lookup after revocation returned %v, want not found", err)
	}
}

// Pause after Redis returns the membership snapshot to make the order deterministic.
type membershipReadBarrier struct {
	rueidis.Client
	read   chan<- struct{}
	resume <-chan struct{}
}

func (b *membershipReadBarrier) Do(ctx context.Context, cmd rueidis.Completed) rueidis.RedisResult {
	parts := cmd.Commands()
	read := len(parts) == 2 && parts[0] == "SMEMBERS"
	result := b.Client.Do(ctx, cmd)
	if read {
		close(b.read)
		select {
		case <-b.resume:
		case <-ctx.Done():
		}
	}
	return result
}

func TestSessionOwnerRemainsIndexed(t *testing.T) {
	store := newRedisTestStore(t)
	ctx := t.Context()
	sess := &session.Session{ID: session.NewID(), UserID: "alice", Challenge: "current"}
	if err := store.Create(ctx, sess); err != nil {
		t.Fatal(err)
	}

	changed := *sess
	changed.UserID = "bob"
	if err := store.Update(ctx, &changed); err != session.ErrSessionOwnerChanged {
		t.Fatalf("owner update returned %v", err)
	}
	changed.Challenge = "replacement"
	if err := store.UpdateIfChallenge(ctx, sess.Challenge, &changed); err != session.ErrSessionOwnerChanged {
		t.Fatalf("owner update with a challenge returned %v", err)
	}

	// Older stores could leave the same ID in another user's index.
	index := store.userKey(changed.UserID)
	addStaleEntry := func() {
		t.Helper()
		if err := store.client.Do(ctx, store.client.B().Sadd().Key(index).Member(sess.ID).Build()).Error(); err != nil {
			t.Fatal(err)
		}
	}
	addStaleEntry()
	stale, err := store.GetByUserID(ctx, changed.UserID)
	if err != nil || len(stale) != 0 {
		t.Fatalf("stale index returned %v, %v", stale, err)
	}
	addStaleEntry()
	if err := store.DeleteByUserID(ctx, changed.UserID); err != nil {
		t.Fatal(err)
	}

	owned, err := store.GetByUserID(ctx, sess.UserID)
	if err != nil || len(owned) != 1 || owned[0].ID != sess.ID {
		t.Fatalf("owner index returned %v, %v", owned, err)
	}
	if err := store.DeleteByUserID(ctx, sess.UserID); err != nil {
		t.Fatal(err)
	}
}

func TestCreatePreservesSubsecondExpiry(t *testing.T) {
	store := newRedisTestStore(t)
	ctx := t.Context()
	deadline := time.Now().Add(850 * time.Millisecond)
	sess := &session.Session{ID: session.NewID(), UserID: "alice", ExpiresAt: &deadline}
	if err := store.Create(ctx, sess); err != nil {
		t.Fatal(err)
	}
	milliseconds, err := store.client.Do(ctx, store.client.B().Pttl().Key(store.sessionKey(sess.ID)).Build()).AsInt64()
	if err != nil || milliseconds <= 0 || milliseconds > 850 {
		t.Fatalf("pending session TTL = %d ms, %v", milliseconds, err)
	}
	if err := store.DeleteByUserID(ctx, sess.UserID); err != nil {
		t.Fatal(err)
	}
}

func TestCreateRejectsDuplicateID(t *testing.T) {
	store := newRedisTestStore(t)
	sess := &session.Session{ID: session.NewID(), UserID: "alice", Challenge: "initial"}
	if err := store.Create(t.Context(), sess); err != nil {
		t.Fatal(err)
	}
	duplicate := &session.Session{ID: sess.ID, UserID: "bob", Challenge: "replacement"}
	if err := store.Create(t.Context(), duplicate); err != session.ErrSessionAlreadyExists {
		t.Fatalf("duplicate create returned %v", err)
	}
	got, err := store.Get(t.Context(), sess.ID)
	if err != nil || got.UserID != sess.UserID || got.Challenge != sess.Challenge {
		t.Fatalf("session after duplicate create = %+v, %v", got, err)
	}
	indexed, err := store.GetByUserID(t.Context(), duplicate.UserID)
	if err != nil || len(indexed) != 0 {
		t.Fatalf("duplicate owner lookup = %v, %v", indexed, err)
	}
}

func TestPruneExpiredIndexes(t *testing.T) {
	store := newRedisTestStore(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	deadline := time.Now().Add(150 * time.Millisecond)
	pending := &session.Session{ID: session.NewID(), UserID: "alice", ExpiresAt: &deadline}
	bound := &session.Session{ID: session.NewID(), UserID: pending.UserID, Challenge: "current", ExpiresAt: &deadline}
	for _, sess := range []*session.Session{pending, bound} {
		if err := store.Create(ctx, sess); err != nil {
			t.Fatal(err)
		}
	}
	renewed := *bound
	renewed.Challenge = "next"
	renewed.ExpiresAt = nil
	if err := store.UpdateIfChallenge(ctx, bound.Challenge, &renewed); err != nil {
		t.Fatal(err)
	}

	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		_, err := store.Get(ctx, pending.ID)
		if err == session.ErrSessionNotFound {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}

	if err := store.PruneExpiredIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	// Read the raw index to avoid the lazy cleanup performed by GetByUserID.
	members, err := store.client.Do(ctx, store.client.B().Smembers().Key(store.userKey(pending.UserID)).Build()).AsStrSlice()
	if err != nil || len(members) != 1 || members[0] != bound.ID {
		t.Fatalf("members after expiry cleanup = %v, %v", members, err)
	}
	queued, err := store.client.Do(ctx, store.client.B().Zcard().Key(store.expiryIndexKey()).Build()).AsInt64()
	if err != nil || queued != 0 {
		t.Fatalf("scheduled expirations after cleanup = %d, %v", queued, err)
	}
}

func TestRebuildUserIndex(t *testing.T) {
	store := newRedisTestStore(t)
	ctx := t.Context()
	deadline := time.Now().Add(time.Hour)
	sess := &session.Session{ID: session.NewID(), UserID: "alice", ExpiresAt: &deadline}
	if err := store.Create(ctx, sess); err != nil {
		t.Fatal(err)
	}

	// Model a legacy session with only a former owner index and no expiry entry.
	for _, cmd := range []rueidis.Completed{
		store.client.B().Del().Key(store.userKey(sess.UserID)).Build(),
		store.client.B().Del().Key(store.expiryIndexKey()).Build(),
		store.client.B().Sadd().Key(store.userKey("former")).Member(sess.ID, session.NewID()).Build(),
	} {
		if err := store.client.Do(ctx, cmd).Error(); err != nil {
			t.Fatal(err)
		}
	}

	for range 2 {
		if err := store.RebuildUserIndex(ctx); err != nil {
			t.Fatal(err)
		}
	}
	former, err := store.client.Do(ctx, store.client.B().Scard().Key(store.userKey("former")).Build()).AsInt64()
	if err != nil || former != 0 {
		t.Fatalf("legacy owner membership count = %d, %v", former, err)
	}
	queued, err := store.client.Do(ctx, store.client.B().Zcard().Key(store.expiryIndexKey()).Build()).AsInt64()
	if err != nil || queued != 1 {
		t.Fatalf("rebuilt scheduled expirations = %d, %v", queued, err)
	}
	current, err := store.GetByUserID(ctx, sess.UserID)
	if err != nil || len(current) != 1 || current[0].ID != sess.ID {
		t.Fatalf("rebuilt owner lookup = %v, %v", current, err)
	}
	if err := store.DeleteByUserID(ctx, sess.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, sess.ID); err != session.ErrSessionNotFound {
		t.Fatalf("session lookup after owner revocation returned %v", err)
	}
}

func TestIndexWritesFollowSessionMutation(t *testing.T) {
	store := newRedisTestStore(t)
	ctx := t.Context()
	deadline := time.Now().Add(time.Hour)
	pending := &session.Session{ID: session.NewID(), UserID: "alice", Challenge: "current", ExpiresAt: &deadline}
	if err := store.Create(ctx, pending); err != nil {
		t.Fatal(err)
	}
	member := (indexMember{ID: pending.ID, UserID: pending.UserID}).encode()
	score := func() int64 {
		t.Helper()
		got, err := store.client.Do(ctx, store.client.B().Zscore().Key(store.expiryIndexKey()).Member(member).Build()).AsInt64()
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	before := score()
	changed := *pending
	extended := deadline.Add(time.Hour)
	changed.ExpiresAt = &extended
	if err := store.UpdateIfChallenge(ctx, "old challenge", &changed); err != session.ErrChallengeChanged {
		t.Fatalf("stale write = %v", err)
	}
	if got := score(); got != before {
		t.Fatalf("expiry after rejected update = %d, want %d", got, before)
	}
	if err := store.UpdateIfChallenge(ctx, pending.Challenge, &changed); err != nil {
		t.Fatal(err)
	}
	if got := score(); got <= before {
		t.Fatalf("expiry was not extended: %d <= %d", got, before)
	}

	if err := store.Delete(ctx, pending.ID); err != nil {
		t.Fatal(err)
	}
	_, err := store.client.Do(ctx, store.client.B().Zscore().Key(store.expiryIndexKey()).Member(member).Build()).AsInt64()
	if !rueidis.IsRedisNil(err) {
		t.Fatalf("expiry after individual deletion = %v, want no entry", err)
	}
	if err := store.Create(ctx, pending); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteByUserID(ctx, pending.UserID); err != nil {
		t.Fatal(err)
	}
	count, err := store.client.Do(ctx, store.client.B().Zcard().Key(store.expiryIndexKey()).Build()).AsInt64()
	if err != nil || count != 0 {
		t.Fatalf("expiry entries after deletion = %d, %v", count, err)
	}
}

func TestCreateRemainsUnchangedWhenIndexIsUnavailable(t *testing.T) {
	store := newRedisTestStore(t)
	ctx := t.Context()
	deadline := time.Now().Add(time.Hour)
	sess := &session.Session{ID: session.NewID(), UserID: "alice", ExpiresAt: &deadline}
	if err := store.client.Do(ctx, store.client.B().Set().Key(store.expiryIndexKey()).Value("unavailable").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if err := store.Create(ctx, sess); err == nil {
		t.Fatal("creation succeeded with an unavailable index")
	}
	if _, err := store.Get(ctx, sess.ID); err != session.ErrSessionNotFound {
		t.Fatalf("lookup after rejected create returned %v", err)
	}
	indexed, err := store.GetByUserID(ctx, sess.UserID)
	if err != nil || len(indexed) != 0 {
		t.Fatalf("memberships after rejected create = %d, %v", len(indexed), err)
	}
}
