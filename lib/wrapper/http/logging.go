package http

import (
	"context"
	"log/slog"
	"time"

	"github.com/snowmerak/dbsc-go/lib/protocol"
)

// WithRegistrationLogging wraps a RegistrationFunc with structured logging.
// It logs the user ID, algorithm, JWK presence, result (session ID or error), and duration.
//
// Usage:
//
//	mux.Handle("POST /dbsc/register",
//	    dbschttp.RegistrationHandler(identify,
//	        dbschttp.WithRegistrationLogging(logger, handleRegistration)))
func WithRegistrationLogging(logger *slog.Logger, fn RegistrationFunc) RegistrationFunc {
	return func(ctx context.Context, userID string, proof *protocol.ProofJWT, signature string) (*protocol.SessionInstruction, *protocol.Challenge, error) {
		start := time.Now()

		logger.InfoContext(ctx, "DBSC registration request",
			slog.String("user", userID),
			slog.String("alg", proof.Header.Algorithm),
			slog.Bool("has_jwk", len(proof.Header.JWK) > 0),
		)

		instruction, challenge, err := fn(ctx, userID, proof, signature)
		duration := time.Since(start)

		if err != nil {
			logger.ErrorContext(ctx, "DBSC registration failed",
				slog.String("user", userID),
				slog.Duration("duration", duration),
				slog.String("error", err.Error()),
			)
			return nil, nil, err
		}

		logger.InfoContext(ctx, "DBSC registration success",
			slog.String("user", userID),
			slog.String("session", instruction.SessionIdentifier),
			slog.Duration("duration", duration),
		)

		return instruction, challenge, nil
	}
}

// WithRefreshLogging wraps a RefreshFunc with structured logging.
// It logs the user ID, session ID, result, and duration.
//
// Usage:
//
//	mux.Handle("POST /dbsc/refresh",
//	    dbschttp.RefreshHandler(identify,
//	        dbschttp.WithRefreshLogging(logger, handleRefresh)))
func WithRefreshLogging(logger *slog.Logger, fn RefreshFunc) RefreshFunc {
	return func(ctx context.Context, userID string, sessionID string, proof *protocol.ProofJWT, signature string) (*protocol.SessionInstruction, *protocol.Challenge, error) {
		start := time.Now()

		logger.InfoContext(ctx, "DBSC refresh request",
			slog.String("user", userID),
			slog.String("session", sessionID),
		)

		instruction, challenge, err := fn(ctx, userID, sessionID, proof, signature)
		duration := time.Since(start)

		if err != nil {
			logger.ErrorContext(ctx, "DBSC refresh failed",
				slog.String("user", userID),
				slog.String("session", sessionID),
				slog.Duration("duration", duration),
				slog.String("error", err.Error()),
			)
			return nil, nil, err
		}

		logger.InfoContext(ctx, "DBSC refresh success",
			slog.String("user", userID),
			slog.String("session", sessionID),
			slog.Duration("duration", duration),
		)

		return instruction, challenge, nil
	}
}
