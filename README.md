# dbsc-go

An experimental Go implementation of the Device Bound Session Credentials (DBSC) protocol for securing web sessions against cookie theft.

DBSC binds user web sessions to their specific device using a secure hardware enclave (e.g., TPM). A copied cookie works until its server-side deadline or until the device rotates it. Refresh requires proof that the device holds the registered private key.

## Features

- **Autonomous DBSC Managers**: High-level wrappers for `net/http` and `gofiber/fiber/v3` that abstract the complex DBSC state machine away from your business logic.
- **Signed Proofs**: Verifies ES256 and RS256 proofs during registration and refresh.
- **Decoupled TTLs**: The browser cookie uses `CookieTTL` rounded up to whole seconds. The server allows two extra seconds beyond `CookieTTL` for rounding and response delivery. `SessionTTL` controls how long the underlying session can be refreshed. A session awaiting registration expires by the initial cookie deadline, including when `SessionTTL` is zero.
- **Event Hooks**: Registration and refresh callbacks run asynchronously in queue order. New events are dropped when the queue is full.

## Supported Frameworks

- Standard `net/http` (`lib/wrapper/http`)
- Fiber v3 (`lib/wrapper/fiber`)

## Same-origin HTTPS flow

1. After login, call `InitiateSession` over HTTPS. It sends a short-lived host-only Secure cookie and a `Secure-Session-Registration` header with a challenge.
2. The browser signs that challenge and posts to `/dbsc/register`. The wrapper verifies the proof with the submitted public key, checks the challenge deadline, and returns same-origin session instructions. An expired registration challenge requires a fresh sign-in.
3. The browser looks up the session by sending its `Sec-Secure-Session-Id` to `/dbsc/refresh`. The server responds to an unsigned request with `403 Forbidden` and `Secure-Session-Challenge: "challenge";id="session-id"`.
4. The browser signs the refresh challenge and retries. The server checks its deadline and verifies the proof with the registered key. An atomic update consumes the challenge and rotates the cookie while retaining the DBSC session identifier.

`ChallengeTTL` defaults to two minutes. The wrappers accept the W3C structured strings and Chrome's unquoted request values. [W3C server considerations](https://w3c.github.io/webappsec-dbsc/#server-considerations) · [Chrome implementation steps](https://developer.chrome.com/docs/web-platform/device-bound-session-credentials#implementation_steps)

The refresh handler distinguishes a missing or expired session from a transient storage error. A transient error returns `503`, so the browser can retry refresh. When a concurrent request wins a challenge update, the handler rereads the session to return its current challenge or issue a fresh one.

`RegistrationPath` and `RefreshPath` default to `/dbsc/register` and `/dbsc/refresh`. Mount the handlers on the configured paths. The registration path must be covered by `CookiePath`, because registration needs the initial cookie. The wrapper checks this when it initializes the cookie configuration and reports invalid settings when starting a session. The cookie and the DBSC session instruction use the same SameSite and path settings.

## Upgrading existing integrations

Use `GetSession` on protected requests to check the cookie's origin and deadline. `Store.Get` looks up the underlying session by DBSC identifier. The wrappers require TLS at the application connection and issue host-only Secure cookies.

Existing sessions require a new sign-in. SQLite adds the cookie and challenge deadline fields when opening an existing database. Custom stores must implement `UpdateIfChallenge` as an atomic comparison and update. Ordinary `Update` calls must also compare the stored challenge with the challenge in the supplied session. Both update operations must reject changes to the session owner.

The built-in stores return `session.ErrSessionAlreadyExists` when `Create` is given an ID already in use. Registration rejects private JWK parameters and stores only the public key fields it needs for verification. A verified refresh also reduces older stored JWKs to those public fields.

Redis uses a single atomic write for a session, its user membership, and its expiry metadata. Redis 6.2 or newer is required for absolute expiry. Standalone and Sentinel keep the existing key names. For Redis Cluster, set `WithPrefix("{dbsc}")` or another prefix with a nonempty hash tag so that a namespace shares one slot. An existing untagged Cluster namespace needs migration to a tagged namespace before writes with this version.

When upgrading a Redis namespace from an older store, call `store.RebuildUserIndex(ctx)` before relying on user-wide session revocation. It scans the configured namespace, rebuilds memberships from live session records, and removes stale entries. You can rerun it after an interruption. New finite sessions queue index cleanup. The store processes a bounded batch after successful creation, and applications with idle periods can call `store.PruneExpiredIndexes(ctx)` from a maintenance loop to clean up during those periods.

## Usage Example

Initialize the DBSC Manager and inject it into your application logic:

```go
package main

import (
	"log/slog"
	"net/http"
	"time"

	dbschttp "github.com/snowmerak/dbsc-go/lib/wrapper/http"
	// Choose your memory or database store implementation
	"github.com/snowmerak/dbsc-go/lib/session/inmemory"
)

func main() {
	store := inmemory.New() // Note: Use a persistent store in production!
	logger := slog.Default()

	// 1. Configure the DBSC engine
	dbscManager := dbschttp.New(dbschttp.Config{
		Store:      store,
		CookieName: "session_id",
		CookieTTL:  10 * time.Minute, // Short-lived bound cookie
		SessionTTL: 0,                // 0 leaves the underlying session without a TTL
		Logger:     logger,
	})

	mux := http.NewServeMux()

	// 2. Attach the fully automated registration and refresh handlers
	mux.HandleFunc("POST /dbsc/register", dbscManager.RegisterHandler())
	mux.HandleFunc("POST /dbsc/refresh", dbscManager.RefreshHandler())

	// 3. Initiate the session upon successful user login
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		// Verify user credentials here...
		username := "alice"

		// dbsc-go creates the session and injects the DBSC Registration headers
		_, err := dbscManager.InitiateSession(w, r, username)
		if err != nil {
			http.Error(w, "Failed to initiate session", http.StatusInternalServerError)
			return
		}
		
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("Login successful"))
	})

	// 4. Verify DBSC status on protected routes
	mux.HandleFunc("GET /protected", func(w http.ResponseWriter, r *http.Request) {
		// GetSession validates the current cookie and its server-side deadline
		sess, err := dbscManager.GetSession(r)
		if err != nil {
			http.Error(w, "Unauthorized or session expired", http.StatusUnauthorized)
			return
		}

		// Check if the current session has successfully completed DBSC hardware binding
		if !sess.IsBound() {
			http.Error(w, "Session is not device-bound", http.StatusForbidden)
			return
		}

		w.Write([]byte("Welcome to the highly secure area!"))
	})

	http.ListenAndServeTLS(":8447", "cert.pem", "key.pem", mux)
}
```

## Using with Web Frameworks (Gin, Echo)

Because our HTTP wrapper (`lib/wrapper/http`) implements standard `http.HandlerFunc`, you can easily adapt it to other popular Go web frameworks without a dedicated wrapper package:

### Gin Example

Use Gin's built-in `gin.WrapF()` adapter:

```go
r := gin.Default()

// Wrap standard http.HandlerFunc into Gin framework handlers
r.POST("/dbsc/register", gin.WrapF(dbscManager.RegisterHandler()))
r.POST("/dbsc/refresh", gin.WrapF(dbscManager.RefreshHandler()))

r.RunTLS(":8444", "cert.pem", "key.pem")
```

### Echo Example

Use Echo's built-in `echo.WrapHandler()` adapter:

```go
e := echo.New()

// Wrap standard http.HandlerFunc into Echo framework handlers
e.POST("/dbsc/register", echo.WrapHandler(http.HandlerFunc(dbscManager.RegisterHandler())))
e.POST("/dbsc/refresh", echo.WrapHandler(http.HandlerFunc(dbscManager.RefreshHandler())))

e.StartTLS(":8445", "cert.pem", "key.pem")
```

## Running the Examples

You must use HTTPS context for DBSC to run properly in modern browsers.
We highly recommend using [`mkcert`](https://github.com/FiloSottile/mkcert) to easily generate locally-trusted development certificates.

```bash
# 1. Install mkcert (if you haven't already)
mkcert -install

# 2. Generate local certificates for the development domain
mkcert -cert-file cert.pem -key-file key.pem test.dbsc.mk localhost 127.0.0.1 ::1

# 3. Add the test domain to your hosts file (e.g., /etc/hosts or C:\Windows\System32\drivers\etc\hosts)
# 127.0.0.1  test.dbsc.mk
```

Once your certificates are generated and trusted, you can run the servers:

```bash
# Run the HTTP example
go run . -mode http

# Run the Fiber example
go run . -mode fiber
```

## Browser verification

Use a current Chrome build with DBSC support and a certificate trusted for the example origin. DBSC is enabled by default on supported Windows devices. In a test build, Chrome's software-key flag can help exercise the protocol without a TPM. [Chrome on Windows](https://developer.chrome.com/blog/dbsc-windows-announcement)

Sign in through the example, confirm a registration event, and wait for the short-lived cookie to expire. Request a protected route through Chrome and check for a refresh event followed by a successful response. For a short local run, set the example's `CookieTTL` to six seconds.

## References

- [Device Bound Session Credentials (DBSC) - Web Platform Docs](https://developer.chrome.com/docs/web-platform/device-bound-session-credentials)
- [DBSC Origin Trial - Chrome for Developers Space](https://developer.chrome.com/blog/dbsc-origin-trial)
- [W3C WebAppSec DBSC - Working Draft](https://github.com/w3c/webappsec-dbsc)
