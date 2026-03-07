//go:build ignore

package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/snowmerak/dbsc-go/lib/protocol"
	dbscfiber "github.com/snowmerak/dbsc-go/lib/wrapper/fiber"
)

func runFiberServer() {
	logger := slog.Default()
	app := fiber.New(fiber.Config{})

	// --- Login endpoint ---
	app.Post("/login", func(c fiber.Ctx) error {
		username := c.FormValue("username")
		password := c.FormValue("password")

		if !validateLogin(username, password) {
			addEvent("LOGIN_FAIL", username, "", "invalid credentials")
			return fiber.NewError(fiber.StatusUnauthorized, "invalid credentials")
		}

		sess, err := createLoginSession(c.Context(), username)
		if err != nil {
			return fiber.NewError(fiber.StatusInternalServerError, err.Error())
		}

		// Set session cookie.
		c.Cookie(&fiber.Cookie{
			Name:     "session_id",
			Value:    sess.ID,
			Path:     "/",
			Secure:   true,
			HTTPOnly: true,
			SameSite: "Lax",
			MaxAge:   60,
		})

		// Send Secure-Session-Registration header to initiate DBSC.
		reg := &protocol.Registration{
			Algorithms: []protocol.Algorithm{protocol.AlgorithmES256, protocol.AlgorithmRS256},
			Path:       "/dbsc/register",
			Challenge:  sess.Challenge,
		}
		dbscfiber.SetRegistration(c, reg)

		return c.JSON(fiber.Map{
			"message":    "login successful",
			"session_id": sess.ID,
		})
	})

	// --- Identify user from session cookie ---
	identifyFromCookie := func(c fiber.Ctx) (string, error) {
		sessionID := c.Cookies("session_id")
		if sessionID == "" {
			return "", errors.New("missing session_id cookie")
		}
		sess, err := store.Get(c.Context(), sessionID)
		if err != nil {
			return "", fmt.Errorf("invalid session: %w", err)
		}
		return sess.UserID, nil
	}

	// --- DBSC Registration endpoint (with logging) ---
	app.Post("/dbsc/register",
		dbscfiber.RegistrationHandler(identifyFromCookie,
			dbscfiber.WithRegistrationLogging(logger, handleRegistration)))

	// --- DBSC Refresh endpoint (with logging) ---
	app.Post("/dbsc/refresh",
		dbscfiber.RefreshHandler(identifyFromCookie,
			dbscfiber.WithRefreshLogging(logger, handleRefresh)))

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

	// --- Protected resource (triggers DBSC refresh when cookie expired) ---
	app.Get("/api/me", func(c fiber.Ctx) error {
		userID, err := identifyFromCookie(c)
		if err != nil {
			return fiber.NewError(fiber.StatusUnauthorized, "unauthorized: "+err.Error())
		}
		return c.JSON(fiber.Map{
			"user": userID,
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

	addr := ":8443"
	log.Printf("[fiber] DBSC example server starting on https://test.dbsc.mk%s", addr)

	ln, err := tls.Listen("tcp", addr, tlsConfig)
	if err != nil {
		log.Fatalf("TLS listen error: %v", err)
	}

	if err := app.Listener(ln); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
