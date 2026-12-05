package main

import (
	"encoding/json"
	"log"
	"log/slog"
	"net/http"
	"time"

	dbschttp "github.com/snowmerak/dbsc-go/lib/wrapper/http"
)

func runHTTPServer() {
	logger := slog.Default()
	mux := http.NewServeMux()

	// Initialize the DBSC Manager
	dbscManager := dbschttp.New(dbschttp.Config{
		Store:      store, // use the global store from main.go
		CookieName: "session_id",
		CookieTTL:  10 * time.Minute,
		SessionTTL: 0,
		Logger:     logger,
		OnEvent:    addEvent,
	})

	// --- Login endpoint ---
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		username := r.FormValue("username")
		password := r.FormValue("password")

		if !validateLogin(username, password) {
			addEvent("LOGIN_FAIL", username, "", "invalid credentials")
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		}

		// InitiateSession handles creating the session, setting the cookie, and setting registration header.
		sess, err := dbscManager.InitiateSession(w, r, username)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		addEvent("LOGIN", username, sess.ID, "login successful")

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if err := json.NewEncoder(w).Encode(map[string]string{
			"message":    "login successful",
			"session_id": sess.ID,
		}); err != nil {
			logger.Debug("failed to write login response", "error", err)
		}
	})

	// --- DBSC Endpoints ---
	// The Manager automatically handles cookie extraction, session validation,
	// proof binding, and challenge/TTL renewal.
	mux.HandleFunc("POST /dbsc/register", dbscManager.RegisterHandler())
	mux.HandleFunc("POST /dbsc/refresh", dbscManager.RefreshHandler())

	// --- Event log API ---
	mux.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		events, next, err := getEvents(r.URL.Query().Get("since"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]any{
			"events": events,
			"total":  next,
		}); err != nil {
			logger.Debug("failed to write events response", "error", err)
		}
	})

	// --- Status API ---
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]string{
			"service": "dbsc-go",
			"mode":    "net/http",
			"status":  "running",
		}); err != nil {
			logger.Debug("failed to write status response", "error", err)
		}
	})

	// --- Protected resource ---
	mux.HandleFunc("GET /api/me", func(w http.ResponseWriter, r *http.Request) {
		sess, err := dbscManager.GetSession(r)
		if err != nil {
			http.Error(w, "invalid session", http.StatusUnauthorized)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(map[string]string{
			"user": sess.UserID,
			"time": time.Now().Format("15:04:05"),
		}); err != nil {
			logger.Debug("failed to write protected response", "error", err)
		}
	})

	// --- Serve static files (test UI) ---
	mux.Handle("GET /", http.FileServer(http.Dir("static")))

	log.Printf("[net/http] DBSC example server starting on https://test.dbsc.mk%s", addr)

	if err := http.ListenAndServeTLS(addr, certFile, keyFile, mux); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
