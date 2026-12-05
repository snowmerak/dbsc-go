package main

import (
	"encoding/json"
	"errors"
	"flag"
	"log"
	"strconv"
	"sync"
	"time"

	"github.com/snowmerak/dbsc-go/lib/session"
	"github.com/snowmerak/dbsc-go/lib/session/inmemory"
)

const addr = ":8447"

// --- Mock User Database ---

var users = map[string]string{
	"alice": "password123",
	"bob":   "hunter2",
}

func validateLogin(username, password string) bool {
	pw, ok := users[username]
	return ok && pw == password
}

// --- Shared Session Store ---

var store session.Store = inmemory.New()

// --- Event Log ---

type Event struct {
	Time    string `json:"time"`
	Type    string `json:"type"`
	User    string `json:"user,omitempty"`
	Session string `json:"session,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

var (
	eventLog   []Event
	eventLogMu sync.RWMutex
)

func addEvent(typ, user, sessionID, detail string) {
	eventLogMu.Lock()
	defer eventLogMu.Unlock()
	e := Event{
		Time:    time.Now().Format("15:04:05"),
		Type:    typ,
		User:    user,
		Session: sessionID,
		Detail:  detail,
	}
	eventLog = append(eventLog, e)
	if len(eventLog) > 100 {
		eventLog = eventLog[len(eventLog)-100:]
	}
	log.Printf("[%s] user=%s session=%s %s", typ, user, sessionID, detail)
}

var errInvalidEventCursor = errors.New("invalid event cursor")

func getEvents(cursor string) ([]Event, error) {
	since := 0
	if cursor != "" {
		offset, err := strconv.Atoi(cursor)
		if err != nil || offset < 0 {
			return nil, errInvalidEventCursor
		}
		since = offset
	}

	eventLogMu.RLock()
	defer eventLogMu.RUnlock()
	if since >= len(eventLog) {
		return nil, nil
	}
	result := make([]Event, len(eventLog)-since)
	copy(result, eventLog[since:])
	return result, nil
}

func getEventCount() int {
	eventLogMu.RLock()
	defer eventLogMu.RUnlock()
	return len(eventLog)
}

// --- JSON helpers ---

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TLS cert/key paths.
const (
	certFile = "cert/cert.pem"
	keyFile  = "cert/key.pem"
)

func main() {
	mode := flag.String("mode", "http", "server mode: http or fiber")
	flag.Parse()

	switch *mode {
	case "http":
		runHTTPServer()
	case "fiber":
		runFiberServer()
	default:
		log.Fatalf("unknown mode: %s (use 'http' or 'fiber')", *mode)
	}
}
