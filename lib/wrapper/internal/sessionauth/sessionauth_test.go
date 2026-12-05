package sessionauth

import (
	"testing"
	"time"
	"unsafe"

	"github.com/snowmerak/dbsc-go/lib/session"
	"github.com/snowmerak/dbsc-go/lib/session/inmemory"
)

func TestIssuedCookieAccountsForMaxAgeRoundingAndDelivery(t *testing.T) {
	issuedAt := time.Date(2026, time.March, 1, 12, 0, 0, 0, time.UTC)
	ttl := 1500 * time.Millisecond
	sess := &session.Session{ID: session.NewID()}

	issueCookie(sess, "https://example.com", issuedAt, Lifetimes{Cookie: ttl})

	maxAge := time.Duration(CookieMaxAge(ttl)) * time.Second
	deliveredAt := issuedAt.Add(time.Second)
	browserExpiry := deliveredAt.Add(maxAge)
	if sess.Cookie.ExpiresAt.Before(browserExpiry) {
		t.Fatalf("server deadline %v comes before browser expiry %v", sess.Cookie.ExpiresAt, browserExpiry)
	}
	if want := issuedAt.Add(ttl).Add(2 * time.Second); !sess.Cookie.ExpiresAt.Equal(want) {
		t.Fatalf("server deadline = %v, want %v", sess.Cookie.ExpiresAt, want)
	}
}

func TestStartOwnsUserID(t *testing.T) {
	store := inmemory.New()
	username := "alice"
	sess, _, err := Start(t.Context(), store, username, "https://example.com", Lifetimes{Cookie: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	stored, err := store.Get(t.Context(), sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.UserID != username || unsafe.StringData(stored.UserID) == unsafe.StringData(username) {
		t.Fatal("persisted session does not own its user ID")
	}
}

func TestPendingSessionUsesEarlierCookieOrSessionDeadline(t *testing.T) {
	for _, ttl := range []time.Duration{0, time.Minute, 10 * time.Second} {
		t.Run(ttl.String(), func(t *testing.T) {
			lifetimes := Lifetimes{Cookie: 30 * time.Second, Session: ttl}
			sess, _, err := Start(t.Context(), inmemory.New(), "alice", "https://example.com", lifetimes)
			if err != nil {
				t.Fatal(err)
			}
			want := sess.Cookie.ExpiresAt
			if ttl > 0 && sess.CreatedAt.Add(ttl).Before(want) {
				want = sess.CreatedAt.Add(ttl)
			}
			if sess.ExpiresAt == nil || !sess.ExpiresAt.Equal(want) {
				t.Fatalf("pending session deadline = %v, want %v", sess.ExpiresAt, want)
			}
		})
	}
}
