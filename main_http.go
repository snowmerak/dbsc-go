//go:build ignore

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/snowmerak/dbsc-go/lib/protocol"
	dbschttp "github.com/snowmerak/dbsc-go/lib/wrapper/http"
)

func runHTTPServer() {
	logger := slog.Default()
	mux := http.NewServeMux()

	// --- Login endpoint ---
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		username := r.FormValue("username")
		password := r.FormValue("password")

		if !validateLogin(username, password) {
			addEvent("LOGIN_FAIL", username, "", "invalid credentials")
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		}

		sess, err := createLoginSession(r.Context(), username)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		// Set session cookie.
		http.SetCookie(w, &http.Cookie{
			Name:     "session_id",
			Value:    sess.ID,
			Path:     "/",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   60,
		})

		// Send Secure-Session-Registration header to initiate DBSC.
		reg := &protocol.Registration{
			Algorithms: []protocol.Algorithm{protocol.AlgorithmES256, protocol.AlgorithmRS256},
			Path:       "/dbsc/register",
			Challenge:  sess.Challenge,
		}
		dbschttp.SetRegistration(w, reg)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]string{
			"message":    "login successful",
			"session_id": sess.ID,
		})
	})

	// --- Identify user from session cookie ---
	identifyFromCookie := func(r *http.Request) (string, error) {
		cookie, err := r.Cookie("session_id")
		if err != nil {
			return "", errors.New("missing session_id cookie")
		}
		sess, err := store.Get(r.Context(), cookie.Value)
		if err != nil {
			return "", fmt.Errorf("invalid session: %w", err)
		}
		return sess.UserID, nil
	}

	// --- DBSC Registration endpoint (with logging) ---
	mux.Handle("POST /dbsc/register",
		dbschttp.RegistrationHandler(identifyFromCookie,
			dbschttp.WithRegistrationLogging(logger, handleRegistration)))

	// --- DBSC Refresh endpoint (with logging) ---
	mux.Handle("POST /dbsc/refresh",
		dbschttp.RefreshHandler(identifyFromCookie,
			dbschttp.WithRefreshLogging(logger, handleRefresh)))

	// --- Event log API ---
	mux.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		sinceStr := r.URL.Query().Get("since")
		since := 0
		if sinceStr != "" {
			since, _ = strconv.Atoi(sinceStr)
		}
		events := getEvents(since)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"events": events,
			"total":  getEventCount(),
		})
	})

	// --- Status API ---
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"service": "dbsc-go",
			"mode":    "net/http",
			"status":  "running",
		})
	})

	// --- Protected resource (triggers DBSC refresh when cookie expired) ---
	mux.HandleFunc("GET /api/me", func(w http.ResponseWriter, r *http.Request) {
		userID, err := identifyFromCookie(r)
		if err != nil {
			http.Error(w, "unauthorized: "+err.Error(), http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"user": userID,
			"time": time.Now().Format("15:04:05"),
		})
	})

	// --- Serve static files (test UI) ---
	mux.Handle("GET /", http.FileServer(http.Dir("static")))

	addr := ":8443"
	log.Printf("[net/http] DBSC example server starting on https://test.dbsc.mk%s", addr)

	if err := http.ListenAndServeTLS(addr, certFile, keyFile, mux); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
