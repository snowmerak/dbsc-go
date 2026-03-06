//go:build ignore

package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log"

	"github.com/gofiber/fiber/v3"
	"github.com/snowmerak/dbsc-go/lib/protocol"
	dbscfiber "github.com/snowmerak/dbsc-go/lib/wrapper/fiber"
)

func runFiberServer() {
	app := fiber.New(fiber.Config{})

	// --- Login endpoint ---
	app.Post("/login", func(c fiber.Ctx) error {
		username := c.FormValue("username")
		password := c.FormValue("password")

		if !validateLogin(username, password) {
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

	// --- DBSC Registration endpoint ---
	app.Post("/dbsc/register",
		dbscfiber.RegistrationHandler(identifyFromCookie, handleRegistration))

	// --- DBSC Refresh endpoint ---
	app.Post("/dbsc/refresh",
		dbscfiber.RefreshHandler(identifyFromCookie, handleRefresh))

	// --- Status endpoint ---
	app.Get("/", func(c fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"service": "dbsc-go",
			"mode":    "fiber",
			"status":  "running",
		})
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
	log.Printf("  POST /login              — login with username/password")
	log.Printf("  POST /dbsc/register      — DBSC registration endpoint")
	log.Printf("  POST /dbsc/refresh       — DBSC refresh endpoint")

	ln, err := tls.Listen("tcp", addr, tlsConfig)
	if err != nil {
		log.Fatalf("TLS listen error: %v", err)
	}

	if err := app.Listener(ln); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
