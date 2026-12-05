package redis

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/redis/rueidis"
	"github.com/snowmerak/dbsc-go/lib/session"
)

func TestDeleteByUserIDKeepsConcurrentSessionIndexed(t *testing.T) {
	address := os.Getenv("DBSC_TEST_REDIS_ADDRESS")
	if address == "" {
		t.Skip("set DBSC_TEST_REDIS_ADDRESS to run the Redis integration test")
	}
	client, err := rueidis.NewClient(rueidis.ClientOption{InitAddress: []string{address}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	prefix := WithPrefix("dbsc-revoke-test:" + session.NewID())
	store := New(client, prefix)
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
	revokingStore := New(&membershipReadBarrier{Client: client, read: snapshotRead, resume: resume}, prefix)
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
