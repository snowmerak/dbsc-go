package sessionauth

import (
	"context"
	"net/http"
	"strings"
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

func TestRefreshContinuesWithWinningChallenge(t *testing.T) {
	const origin = "https://example.com"
	store := &competingChallengeStore{Store: inmemory.New()}
	sess := &session.Session{
		ID: session.NewID(), UserID: "alice", State: session.StateBound,
		Challenge: "consumed", Cookie: &session.CookieCredential{Origin: origin},
	}
	if err := store.Create(t.Context(), sess); err != nil {
		t.Fatal(err)
	}
	got, cookie, err := Refresh(t.Context(), store, sess.ID, origin, "", Lifetimes{Challenge: time.Minute})
	if err != ErrInvalidProof || cookie != "" || got == nil || got.Challenge != "winning challenge" {
		t.Fatalf("outcome after competing refresh = %v, challenge available = %t", err, got != nil)
	}
}

type competingChallengeStore struct {
	session.Store
}

func (s *competingChallengeStore) UpdateIfChallenge(ctx context.Context, expected string, next *session.Session) error {
	winner := *next
	winner.Challenge = "winning challenge"
	if err := s.Store.UpdateIfChallenge(ctx, expected, &winner); err != nil {
		return err
	}
	return session.ErrChallengeChanged
}

func TestCookieSettingsMatchRefreshInstruction(t *testing.T) {
	cookies, err := (CookieSettings{
		Path: "/app", RegistrationPath: "/app/dbsc/register", RefreshPath: "/app/dbsc/refresh",
		SameSite: http.SameSiteDefaultMode,
	}).WithDefaults()
	if err != nil {
		t.Fatal(err)
	}
	sess := &session.Session{Cookie: &session.CookieCredential{Origin: "https://example.com"}}
	instruction := cookies.Instruction(sess)
	_, attributes, _ := strings.Cut(cookies.Header("cookie", time.Minute), "; ")
	issuedAttributes := strings.Replace(attributes, "; Max-Age=60", "", 1)
	if strings.Contains(instruction.Credentials[0].Attributes, "SameSite") ||
		issuedAttributes != instruction.Credentials[0].Attributes ||
		instruction.RefreshURL != "/app/dbsc/refresh" {
		t.Fatalf("issued cookie and refresh instruction differ: %q, %q", issuedAttributes, instruction.Credentials[0].Attributes)
	}
	if _, err := (CookieSettings{Path: "/app"}).WithDefaults(); err == nil {
		t.Fatal("cookie path outside registration endpoint was accepted")
	}
}
