package main

import (
	"crypto/tls"
	"log"
	"log/slog"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v3"
	fiberlogger "github.com/gofiber/fiber/v3/middleware/logger"
	dbscfiber "github.com/snowmerak/dbsc-go/lib/wrapper/fiber"
)

func runFiberServer() {
	logger := slog.Default()
	app := fiber.New(fiber.Config{})
	// Configure logger to skip /api/events spam
	app.Use(fiberlogger.New(fiberlogger.Config{
		Next: func(c fiber.Ctx) bool {
			return c.Path() == "/api/events"
		},
	}))

	// Initialize the DBSC Manager
	dbscManager := dbscfiber.New(dbscfiber.Config{
		Store:      store, // use the global store from main.go
		CookieName: "session_id",
		CookieTTL:  1 * time.Minute,
		SessionTTL: 0,
		Secure:     true,
		Logger:     logger,
		OnEvent:    addEvent,
	})

	// --- Login endpoint ---
	app.Post("/login", func(c fiber.Ctx) error {
		username := c.FormValue("username")
		password := c.FormValue("password")

		if !validateLogin(username, password) {
			addEvent("LOGIN_FAIL", username, "", "invalid credentials")
			return fiber.NewError(fiber.StatusUnauthorized, "invalid credentials")
		}

		// InitiateSession handles creating the session, setting the cookie, and setting registration header.
		sess, err := dbscManager.InitiateSession(c, username)
		if err != nil {
			return fiber.NewError(fiber.StatusInternalServerError, err.Error())
		}

		addEvent("LOGIN", username, sess.ID, "login successful")

		return c.JSON(fiber.Map{
			"message":    "login successful",
			"session_id": sess.ID,
		})
	})

	// --- DBSC Endpoints ---
	// The Manager automatically handles cookie extraction, session validation,
	// proof binding, and challenge/TTL renewal.
	app.Post("/dbsc/register", dbscManager.RegisterHandler())
	app.Post("/dbsc/refresh", dbscManager.RefreshHandler())

	// --- Event log API ---
	app.Get("/api/events", func(c fiber.Ctx) error {
		since, _ := strconv.Atoi(c.Query("since", "0"))
		events := getEvents(since)
		return c.JSON(fiber.Map{
			"events": events,
			"total":  getEventCount(),
		})
	})

	// --- Status API ---
	app.Get("/api/status", func(c fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"service": "dbsc-go",
			"mode":    "fiber",
			"status":  "running",
		})
	})

	// --- Protected resource ---
	app.Get("/api/me", func(c fiber.Ctx) error {
		sessionID := c.Cookies("session_id")
		if sessionID == "" {
			return fiber.NewError(fiber.StatusUnauthorized, "missing session cookie")
		}
		sess, err := store.Get(c.Context(), sessionID)
		if err != nil {
			return fiber.NewError(fiber.StatusUnauthorized, "invalid session")
		}
		return c.JSON(fiber.Map{
			"user": sess.UserID,
			"time": time.Now().Format("15:04:05"),
		})
	})

	// --- Serve static files (test UI) ---
	app.Get("/*", func(c fiber.Ctx) error {
		return c.SendFile("static/index.html")
	})

	// Load TLS certificate.
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		log.Fatalf("failed to load TLS cert: %v", err)
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
	}

	log.Printf("[fiber] DBSC example server starting on https://test.dbsc.mk%s", addr)

	ln, err := tls.Listen("tcp", addr, tlsConfig)
	if err != nil {
		log.Fatalf("TLS listen error: %v", err)
	}

	if err := app.Listener(ln); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
