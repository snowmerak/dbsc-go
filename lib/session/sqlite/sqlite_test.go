package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/snowmerak/dbsc-go/lib/session"
)

func TestOpenLegacyDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	legacySchema := strings.NewReplacer("cookie     TEXT,", "", "challenge_expires_at TEXT,", "").Replace(createTableSQL)
	_, err = db.Exec(legacySchema + `
		INSERT INTO sessions (id, user_id, state, challenge, created_at)
		VALUES ('legacy-session', 'alice', 'bound', 'old challenge', '2026-03-07T00:00:00Z');
	`)
	closeErr := db.Close()
	if err != nil {
		t.Fatal(err)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}

	for range 2 {
		store, err := New(path)
		if err != nil {
			t.Fatal(err)
		}
		legacy, err := store.Get(t.Context(), "legacy-session")
		closeErr := store.Close()
		if err != nil {
			t.Fatal(err)
		}
		if closeErr != nil {
			t.Fatal(closeErr)
		}
		if !legacy.IsBound() || legacy.UserID != "alice" || legacy.Cookie != nil {
			t.Fatalf("unexpected legacy session: %+v", legacy)
		}
	}
}

func TestCreatePrunesExpiredSessions(t *testing.T) {
	store, err := New(filepath.Join(t.TempDir(), "sessions.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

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
	var rows int
	if err := store.db.QueryRowContext(t.Context(), `SELECT count(*) FROM sessions WHERE id=?`, stale.ID).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatal("the expired row was retained after cleanup")
	}
}

func TestCreateRejectsDuplicateID(t *testing.T) {
	store, err := New(filepath.Join(t.TempDir(), "sessions.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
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

func TestUpdateChecksExpiryAfterWaitingForConnection(t *testing.T) {
	store, err := New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	expires := time.Now().Add(150 * time.Millisecond)
	sess := &session.Session{ID: session.NewID(), UserID: "alice", ExpiresAt: &expires}
	if err := store.Create(ctx, sess); err != nil {
		t.Fatal(err)
	}

	conn, err := store.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	waitCount := store.db.Stats().WaitCount
	next := *sess
	next.ExpiresAt = nil
	finished := make(chan error, 1)
	go func() { finished <- store.Update(ctx, &next) }()

	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for store.db.Stats().WaitCount == waitCount {
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatal("update never waited for SQLite connection")
		}
	}
	if !time.Now().Before(expires) {
		t.Fatal("session expired before the test observed the waiting update")
	}
	timer := time.NewTimer(time.Until(expires))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-finished:
		if err != session.ErrSessionNotFound {
			t.Fatalf("expired session update returned %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
