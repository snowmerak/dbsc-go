package inmemory

import (
	"testing"
	"time"

	"github.com/snowmerak/dbsc-go/lib/session"
)

func TestCreatePrunesExpiredSessions(t *testing.T) {
	store := New()
	expiredAt := time.Now().Add(-time.Minute)
	stale := &session.Session{ID: session.NewID(), UserID: "alice", ExpiresAt: &expiredAt}
	if err := store.Create(t.Context(), stale); err != nil {
		t.Fatal(err)
	}

	store.nextCleanup.Store(0)
	fresh := &session.Session{ID: session.NewID(), UserID: stale.UserID}
	if err := store.Create(t.Context(), fresh); err != nil {
		t.Fatal(err)
	}
	if _, exists := store.sessions.Load(stale.ID); exists {
		t.Fatal("the expired record was retained after cleanup")
	}
	if _, err := store.Get(t.Context(), fresh.ID); err != nil {
		t.Fatal(err)
	}
}

func TestCreateRejectsDuplicateID(t *testing.T) {
	store := New()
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

}
