# dbsc-go

An experimental Go implementation of the Device Bound Session Credentials (DBSC) protocol for securing web sessions against cookie theft.

DBSC binds user web sessions to their specific device using a secure hardware enclave (e.g., TPM). A copied cookie works until its server-side deadline or until the device rotates it. Refresh requires proof that the device holds the registered private key.

## Features

- **Autonomous DBSC Managers**: High-level wrappers for `net/http` and `gofiber/fiber/v3` that abstract the complex DBSC state machine away from your business logic.
- **Signed Proofs**: Verifies ES256 and RS256 proofs during registration and refresh.
- **Decoupled TTLs**: Each cookie expires on the server after `CookieTTL`. `SessionTTL` controls how long the underlying session can be refreshed.
- **Event Hooks**: Observe session lifecycle events (Login, Register, Refresh, Terminate) through asynchronous callbacks to integrate with your application's logging or metrics.

## Supported Frameworks

- Standard `net/http` (`lib/wrapper/http`)
- Fiber v3 (`lib/wrapper/fiber`)

## The DBSC Flow (How it works)

`dbsc-go` completely manages the three key phases of a DBSC session:

1. **Initiation (Login)**
   When a user successfully authenticates (e.g., via password or OAuth), the server calls `InitiateSession()`, which responds with a `Secure-Session-Registration` header and a short-lived cookie. This triggers the browser to generate a new cryptographic keypair in its TPM.

2. **Registration (Binding)**
   The browser immediately reaches out to the `/dbsc/register` endpoint with a JWT proof signed by the newly created private key. 
   - If the proof is missing or invalid, the Manager issues a `403 Forbidden` response along with a `Secure-Session-Challenge`.
   - Once verified, the Manager associates the public key with the active session (State Bound), and returns the DBSC `SessionInstruction` JSON telling the browser how to maintain the session.

3. **Background Refresh**
   When the short-lived cookie is about to expire or is already expired, the browser silently sends a request to `/dbsc/refresh`.
   - To save bandwidth, the browser initially sends an optimistic fetch (no proof).
   - Expectedly, the Manager rejects this with a `403 Forbidden` and the current `Secure-Session-Challenge` attached to the user's `SessionID`.
   - The browser signs the challenge using its TPM and retries. The Manager verifies the proof with the registered key and consumes the challenge once. It replaces the current cookie while retaining the DBSC session identifier.

## Upgrading existing integrations

Use the wrapper's `GetSession` on each protected request. Cookie values are credentials with their own deadline, and `Store.Get` retrieves a session by its DBSC identifier.

Existing sessions issued before cookie validation require users to sign in again. SQLite adds the cookie field when opening an existing database. Custom session stores must implement `UpdateIfChallenge` as an atomic comparison and update.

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
		Secure:     true,             // Always use HTTPS for DBSC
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

## Browser Requirements (Chrome Flags)

To test DBSC locally, you must enable the following flags in `chrome://flags` (Available on Mac, Windows, Linux, and ChromeOS):

- **Device Bound Session Credentials with software keys** (`#enable-bound-session-credentials-software-keys-for-manual-testing`)
  - Set to: **Enabled**
  - *Note: Enables mock software-backed keys for testing without requiring actual TPM hardware.*
  
- **Device Bound Session Credentials (Standard)** (`#enable-standard-device-bound-session-credentials`)
  - Set to: **Enabled - For developers**
  
- **Device Bound Session Credentials (Standard) Persistence** (`#enable-standard-device-bound-session-persistence`)
  - Set to: **Enabled**
  
- **Device Bound Session Credentials (Standard) - Federated Registrations** (`#enable-standard-device-bound-session-credentials-federated-sessions`)
  - Set to: **Enabled - For developers**
  
- **Device Bound Session Credentials (Standard) DevTools Debugging** (`#enable-standard-device-bound-session-devtools-debugging`)
  - Set to: **Enabled**

## References

- [Device Bound Session Credentials (DBSC) - Web Platform Docs](https://developer.chrome.com/docs/web-platform/device-bound-session-credentials)
- [DBSC Origin Trial - Chrome for Developers Space](https://developer.chrome.com/blog/dbsc-origin-trial)
- [W3C WebAppSec DBSC - Working Draft](https://github.com/w3c/webappsec-dbsc)
