package wrapper_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/snowmerak/dbsc-go/lib/protocol"
	"github.com/snowmerak/dbsc-go/lib/session"
	"github.com/snowmerak/dbsc-go/lib/session/inmemory"
	"github.com/snowmerak/dbsc-go/lib/session/sqlite"
	dbscfiber "github.com/snowmerak/dbsc-go/lib/wrapper/fiber"
	dbschttp "github.com/snowmerak/dbsc-go/lib/wrapper/http"
)

func TestSessionCredentials(t *testing.T) {
	t.Run("net/http with memory store", func(t *testing.T) {
		store := inmemory.New()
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
		checkSessionCredentials(t, store, func(r *http.Request) (*http.Response, error) {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			return w.Result(), nil
		})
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
		checkSessionCredentials(t, store, func(r *http.Request) (*http.Response, error) {
			return app.Test(r, fiber.TestConfig{Timeout: 5 * time.Second})
		})
	})
}

func checkSessionCredentials(t *testing.T, store session.Store, serve func(*http.Request) (*http.Response, error)) {
	t.Helper()

	request := func(method, path, id, proof string, cookie *http.Cookie) *http.Response {
		r := httptest.NewRequest(method, path, nil)
		if id != "" {
			r.Header.Set("Sec-Secure-Session-Id", id)
		}
		if proof != "" {
			r.Header.Set("Secure-Session-Response", proof)
		}
		if cookie != nil {
			r.AddCookie(cookie)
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

	login := request(http.MethodPost, "/login", "", "", nil)
	initial := issuedCookie(t, login)
	body, err := io.ReadAll(login.Body)
	if err != nil {
		t.Fatal(err)
	}
	id := string(body)
	if initial.Value == id {
		t.Fatal("cookie is the DBSC session identifier")
	}
	expectStatus(t, request(http.MethodGet, "/me", "", "", initial), http.StatusNoContent)

	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherDevice, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	active := load(id)
	wrongChallenge := signProof(t, device, "different challenge", true)
	expectStatus(t, request(http.MethodPost, "/dbsc/register", "", wrongChallenge, initial), http.StatusForbidden)

	registration := signProof(t, device, active.Challenge, true)
	boundCookie := issuedCookie(t, request(http.MethodPost, "/dbsc/register", "", registration, initial))
	expectStatus(t, request(http.MethodGet, "/me", "", "", initial), http.StatusUnauthorized)

	bound := load(id)
	wrongKey := signProof(t, otherDevice, bound.Challenge, false)
	expectStatus(t, request(http.MethodPost, "/dbsc/refresh", id, wrongKey, nil), http.StatusForbidden)
	expectStatus(t, request(http.MethodGet, "/me", "", "", boundCookie), http.StatusNoContent)

	bound.Cookie.ExpiresAt = time.Now().Add(-time.Minute)
	if err := store.Update(t.Context(), bound); err != nil {
		t.Fatal(err)
	}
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
