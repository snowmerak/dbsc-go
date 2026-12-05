package sessionauth

import (
	"testing"
	"time"

	"github.com/snowmerak/dbsc-go/lib/session"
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
