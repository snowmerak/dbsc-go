package main

import (
	"encoding/json"
	"errors"
	"flag"
	"log"
	"slices"
	"strconv"
	"strings"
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

const eventLogLimit = 100

type eventBuffer struct {
	mu      sync.RWMutex
	entries []Event
	total   int
}

var eventLog eventBuffer

func (b *eventBuffer) append(e Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.entries = append(b.entries, e)
	b.total++
	if len(b.entries) > eventLogLimit {
		b.entries = b.entries[len(b.entries)-eventLogLimit:]
	}
}

func (b *eventBuffer) since(cursor int) ([]Event, int) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if cursor >= b.total {
		return nil, b.total
	}
	first := b.total - len(b.entries)
	return slices.Clone(b.entries[max(cursor, first)-first:]), b.total
}

func addEvent(typ, user, sessionID, detail string) {
	eventLog.append(Event{
		Time:    time.Now().Format("15:04:05"),
		Type:    typ,
		User:    strings.Clone(user),
		Session: sessionID,
		Detail:  detail,
	})
	log.Printf("[%s] user=%s session=%s %s", typ, user, sessionID, detail)
}

var errInvalidEventCursor = errors.New("invalid event cursor")

func getEvents(cursor string) ([]Event, int, error) {
	since := 0
	if cursor != "" {
		offset, err := strconv.Atoi(cursor)
		if err != nil || offset < 0 {
			return nil, 0, errInvalidEventCursor
		}
		since = offset
	}
	events, next := eventLog.since(since)
	return events, next, nil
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
