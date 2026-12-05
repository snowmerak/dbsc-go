package sqlite

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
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
