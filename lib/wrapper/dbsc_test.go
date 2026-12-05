package wrapper_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/redis/rueidis"
	"github.com/snowmerak/dbsc-go/lib/protocol"
	"github.com/snowmerak/dbsc-go/lib/session"
	"github.com/snowmerak/dbsc-go/lib/session/inmemory"
	redissession "github.com/snowmerak/dbsc-go/lib/session/redis"
	"github.com/snowmerak/dbsc-go/lib/session/sqlite"
	dbscfiber "github.com/snowmerak/dbsc-go/lib/wrapper/fiber"
	dbschttp "github.com/snowmerak/dbsc-go/lib/wrapper/http"
)

func TestSessionCredentials(t *testing.T) {
	t.Run("net/http with memory store", func(t *testing.T) {
		checkHTTP(t, inmemory.New())
	})
	t.Run("Fiber with SQLite store", func(t *testing.T) {
		path := filepath.ToSlash(filepath.Join(t.TempDir(), "sessions.sqlite"))
		store, err := sqlite.New("file:" + path + "?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := store.Close(); err != nil {
				t.Error(err)
			}
		})
		checkFiber(t, store)
	})
	t.Run("live Redis", func(t *testing.T) {
		address := os.Getenv("DBSC_TEST_REDIS_ADDRESS")
		if address == "" {
			t.Skip("set DBSC_TEST_REDIS_ADDRESS to run the Redis integration test")
		}
		client, err := rueidis.NewClient(rueidis.ClientOption{InitAddress: []string{address}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(client.Close)
		t.Run("net/http", func(t *testing.T) {
			checkHTTP(t, redissession.New(client, redissession.WithPrefix("{dbsc-wrapper-test:"+session.NewID()+"}")))
		})
		t.Run("Fiber", func(t *testing.T) {
			checkFiber(t, redissession.New(client, redissession.WithPrefix("{dbsc-wrapper-test:"+session.NewID()+"}")))
		})
	})
}

type readFaultStore struct {
	session.Store
	failNextRead atomic.Bool
}

func (s *readFaultStore) Get(ctx context.Context, id string) (*session.Session, error) {
	if s.failNextRead.Swap(false) {
		return nil, errors.New("temporary session store read failure")
	}
	return s.Store.Get(ctx, id)
}

func checkHTTP(t *testing.T, backend session.Store) {
	t.Helper()
	store := &readFaultStore{Store: backend}
	manager := dbschttp.New(dbschttp.Config{Store: store})
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		sess, err := manager.InitiateSession(w, r, "alice")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, sess.ID)
	})
	mux.HandleFunc("POST /dbsc/register", manager.RegisterHandler())
	mux.HandleFunc("POST /dbsc/refresh", manager.RefreshHandler())
	mux.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
		if _, err := manager.GetSession(r); err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	plain := httptest.NewRecorder()
	mux.ServeHTTP(plain, httptest.NewRequest(http.MethodPost, "http://example.com/login", nil))
	expectStatus(t, plain.Result(), http.StatusInternalServerError)
	if len(plain.Result().Cookies()) != 0 {
		t.Fatal("plain HTTP login issued a cookie")
	}
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	checkSessionCredentials(t, store, server.URL, server.Client().Do)
}

func checkFiber(t *testing.T, backend session.Store) {
	t.Helper()
	store := &readFaultStore{Store: backend}
	app := fiber.New()
	manager := dbscfiber.New(dbscfiber.Config{Store: store})
	app.Post("/login", func(c fiber.Ctx) error {
		sess, err := manager.InitiateSession(c, "alice")
		if err != nil {
			return err
		}
		return c.SendString(sess.ID)
	})
	app.Post("/dbsc/register", manager.RegisterHandler())
	app.Post("/dbsc/refresh", manager.RefreshHandler())
	app.Get("/me", func(c fiber.Ctx) error {
		if _, err := manager.GetSession(c); err != nil {
			return fiber.ErrUnauthorized
		}
		return c.SendStatus(http.StatusNoContent)
	})
	reference := httptest.NewTLSServer(nil)
	t.Cleanup(reference.Close)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsListener := tls.NewListener(listener, reference.TLS.Clone())
	done := make(chan error, 1)
	go func() {
		done <- app.Listener(tlsListener, fiber.ListenConfig{DisableStartupMessage: true})
	}()
	t.Cleanup(func() {
		if err := app.ShutdownWithTimeout(5 * time.Second); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	checkSessionCredentials(t, store, "https://"+listener.Addr().String(), reference.Client().Do)
}

func checkSessionCredentials(t *testing.T, store *readFaultStore, origin string, serve func(*http.Request) (*http.Response, error)) {
	t.Helper()

	request := func(method, path, id, proof string, cookie *http.Cookie, modify ...func(*http.Request)) *http.Response {
		r, err := http.NewRequestWithContext(t.Context(), method, origin+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if id != "" {
			r.Header.Set("Sec-Secure-Session-Id", (&protocol.SessionID{ID: id}).Serialize())
		}
		if proof != "" {
			r.Header.Set("Secure-Session-Response", (&protocol.SessionResponse{JWT: proof}).Serialize())
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		for _, mutate := range modify {
			mutate(r)
		}
		resp, err := serve(r)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}
	load := func(id string) *session.Session {
		sess, err := store.Get(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return sess
	}

	login := func() (string, *http.Cookie) {
		resp := request(http.MethodPost, "/login", "", "", nil)
		cookie := issuedCookie(t, resp)
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		id := string(body)
		active := load(id)
		expected := (&protocol.Registration{
			Algorithms: []protocol.Algorithm{protocol.AlgorithmES256, protocol.AlgorithmRS256},
			Path:       "/dbsc/register", Challenge: active.Challenge,
		}).Serialize()
		if got := resp.Header.Get("Secure-Session-Registration"); got != expected {
			t.Fatalf("registration header = %q, want %q", got, expected)
		}
		if cookie.Value == id || !cookie.Secure || cookie.Domain != "" {
			t.Fatal("expected a distinct host-only Secure cookie")
		}
		return id, cookie
	}

	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherDevice, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	expiredID, expiredCookie := login()
	expired := load(expiredID)
	expired.ChallengeExpiresAt = time.Now().Add(-time.Minute)
	if err := store.Update(t.Context(), expired); err != nil {
		t.Fatal(err)
	}
	staleRegistration := signProof(t, device, expired.Challenge, true)
	rejected := request(http.MethodPost, "/dbsc/register", "", staleRegistration, expiredCookie)
	expectStatus(t, rejected, http.StatusForbidden)
	if len(rejected.Cookies()) != 0 || rejected.Header.Get("Secure-Session-Challenge") != "" {
		t.Fatal("expired registration issued a credential or a refresh challenge")
	}
	if load(expiredID).IsBound() {
		t.Fatal("expired registration bound the session")
	}

	id, initial := login()
	expectStatus(t, request(http.MethodGet, "/me", "", "", initial), http.StatusNoContent)
	expectStatus(t, request(http.MethodGet, "/me", "", "", initial, func(r *http.Request) {
		r.Host = "other.example"
	}), http.StatusUnauthorized)

	active := load(id)
	wrongChallenge := signProof(t, device, "different challenge", true)
	expectStatus(t, request(http.MethodPost, "/dbsc/register", "", wrongChallenge, initial), http.StatusForbidden)

	registration := signProof(t, device, active.Challenge, true)
	boundCookie := issuedCookie(t, request(http.MethodPost, "/dbsc/register", "", registration, initial))
	store.failNextRead.Store(true)
	unavailable := request(http.MethodPost, "/dbsc/refresh", id, "", nil)
	expectStatus(t, unavailable, http.StatusServiceUnavailable)
	if len(unavailable.Cookies()) != 0 {
		t.Fatal("temporary store lookup failure issued a cookie")
	}
	expectStatus(t, request(http.MethodGet, "/me", "", "", initial), http.StatusUnauthorized)

	ownerSnapshot := load(id)
	changedOwner := *ownerSnapshot
	changedOwner.UserID = "another user"
	if err := store.Update(t.Context(), &changedOwner); err != session.ErrSessionOwnerChanged {
		t.Fatalf("updating session owner returned %v, want owner changed", err)
	}
	changedOwner.Challenge = "replacement challenge"
	if err := store.UpdateIfChallenge(t.Context(), ownerSnapshot.Challenge, &changedOwner); err != session.ErrSessionOwnerChanged {
		t.Fatalf("updating session owner with a challenge returned %v, want owner changed", err)
	}
	if sess := load(id); sess.UserID != ownerSnapshot.UserID || sess.Challenge != ownerSnapshot.Challenge {
		t.Fatal("rejecting an owner change modified the stored session")
	}

	challenge := func(resp *http.Response) *session.Session {
		expectStatus(t, resp, http.StatusForbidden)
		sess := load(id)
		expected := (&protocol.Challenge{Value: sess.Challenge, SessionID: id}).Serialize()
		if got := resp.Header.Get("Secure-Session-Challenge"); got != expected ||
			!time.Now().Before(sess.ChallengeExpiresAt) || len(resp.Cookies()) != 0 {
			t.Fatalf("invalid refresh challenge response: %q", got)
		}
		return sess
	}

	expectStatus(t, request(http.MethodPost, "/dbsc/refresh?session_id="+id, "", "", boundCookie), http.StatusBadRequest)
	expectStatus(t, request(http.MethodPost, "/dbsc/refresh", id, "", nil, func(r *http.Request) {
		r.Header.Set("Origin", "https://other.example")
	}), http.StatusForbidden)
	expectStatus(t, request(http.MethodPost, "/dbsc/refresh", id, "", nil, func(r *http.Request) {
		r.Host = "other.example"
	}), http.StatusUnauthorized)

	bound := challenge(request(http.MethodPost, "/dbsc/refresh", id, "", nil))
	wrongKey := signProof(t, otherDevice, bound.Challenge, false)
	challenge(request(http.MethodPost, "/dbsc/refresh", id, wrongKey, nil))
	expectStatus(t, request(http.MethodGet, "/me", "", "", boundCookie), http.StatusNoContent)

	bound.Cookie.ExpiresAt = time.Now().Add(-time.Minute)
	bound.ChallengeExpiresAt = time.Now().Add(-time.Minute)
	if err := store.Update(t.Context(), bound); err != nil {
		t.Fatal(err)
	}
	staleRefresh := signProof(t, device, bound.Challenge, false)
	replacement := challenge(request(http.MethodPost, "/dbsc/refresh", id, staleRefresh, nil))
	if replacement.Challenge == bound.Challenge {
		t.Fatal("expired refresh challenge was reissued")
	}
	bound = replacement
	if bound.ExpiresAt != nil {
		t.Fatal("default session has a backend deadline")
	}
	expectStatus(t, request(http.MethodGet, "/me", "", "", boundCookie), http.StatusUnauthorized)

	proof := signProof(t, device, bound.Challenge, false)
	refreshed := issuedCookie(t, request(http.MethodPost, "/dbsc/refresh", id, proof, nil))
	if refreshed.Value == boundCookie.Value {
		t.Fatal("refresh reused the cookie")
	}
	expectStatus(t, request(http.MethodGet, "/me", "", "", refreshed), http.StatusNoContent)
	replay := request(http.MethodPost, "/dbsc/refresh", id, proof, nil)
	expectStatus(t, replay, http.StatusForbidden)
	if len(replay.Cookies()) != 0 {
		t.Fatal("replayed proof issued a cookie")
	}
	expectStatus(t, request(http.MethodGet, "/me", "", "", &http.Cookie{Name: refreshed.Name, Value: id}), http.StatusUnauthorized)

	// An application can hold a snapshot while the browser rotates its cookie.
	stale := challenge(request(http.MethodPost, "/dbsc/refresh", id, "", nil))
	freshProof := signProof(t, device, stale.Challenge, false)
	rotated := issuedCookie(t, request(http.MethodPost, "/dbsc/refresh", id, freshProof, nil))
	stale.UserID = "updated by the application"
	if err := store.Update(t.Context(), stale); err != session.ErrChallengeChanged {
		t.Fatalf("update with a stale session snapshot returned %v", err)
	}
	expectStatus(t, request(http.MethodGet, "/me", "", "", refreshed), http.StatusUnauthorized)
	expectStatus(t, request(http.MethodGet, "/me", "", "", rotated), http.StatusNoContent)

	next := load(id)
	next.Challenge = "new challenge"
	if err := store.UpdateIfChallenge(t.Context(), bound.Challenge, next); err != session.ErrChallengeChanged {
		t.Fatalf("update with a consumed challenge returned %v", err)
	}

	current := load(id)
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, challenge := range []string{"first update", "second update"} {
		go func() {
			next := *current
			next.Challenge = challenge
			<-start
			results <- store.UpdateIfChallenge(t.Context(), current.Challenge, &next)
		}()
	}
	close(start)
	var committed, conflicts int
	for range 2 {
		switch err := <-results; err {
		case nil:
			committed++
		case session.ErrChallengeChanged:
			conflicts++
		default:
			t.Errorf("concurrent update: %v", err)
		}
	}
	if committed != 1 || conflicts != 1 {
		t.Fatalf("concurrent updates: %d committed, %d rejected", committed, conflicts)
	}
}

func issuedCookie(t *testing.T, resp *http.Response) *http.Cookie {
	t.Helper()
	expectStatus(t, resp, http.StatusOK)
	cookies := resp.Cookies()
	if len(cookies) != 1 || cookies[0].MaxAge <= 0 {
		t.Fatal("expected one short-lived cookie")
	}
	return cookies[0]
}

func expectStatus(t *testing.T, resp *http.Response, want int) {
	t.Helper()
	if resp.StatusCode != want {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want %d (%s)", resp.StatusCode, want, body)
	}
}

func signProof(t *testing.T, key *ecdsa.PrivateKey, challenge string, registration bool) string {
	t.Helper()
	proof := protocol.ProofJWT{
		Header:  protocol.ProofHeader{Type: "dbsc+jwt", Algorithm: "ES256"},
		Payload: protocol.ProofPayload{Challenge: challenge},
	}
	if registration {
		encode := base64.RawURLEncoding.EncodeToString
		jwk, err := json.Marshal(map[string]string{
			"kty": "EC", "crv": "P-256",
			"x": encode(key.X.FillBytes(make([]byte, 32))),
			"y": encode(key.Y.FillBytes(make([]byte, 32))),
		})
		if err != nil {
			t.Fatal(err)
		}
		proof.Header.JWK = jwk
	}
	unsigned, err := proof.EncodeUnsigned()
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(unsigned))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	var signature [64]byte
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature[:])
}
