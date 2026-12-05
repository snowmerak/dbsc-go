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

	return New(client, WithPrefix("dbsc-store-test:"+session.NewID()))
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
