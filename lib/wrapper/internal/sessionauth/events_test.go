package sessionauth

import (
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

func TestEventDispatcherDeliversInOrderWithoutBlocking(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)

	delivered := make(chan string, 2)
	dispatcher := NewEventDispatcher(func(typ, _, _, _ string) {
		if typ == "REGISTER" {
			close(started)
			<-release
		}
		delivered <- typ
	}, nil)

	enqueued := make(chan struct{})
	go func() {
		dispatcher.Notify("REGISTER", "alice", "session", "")
		dispatcher.Notify("REFRESH", "alice", "session", "")
		close(enqueued)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("registration callback did not start")
	}
	select {
	case <-enqueued:
	case <-time.After(time.Second):
		t.Fatal("queuing a refresh waited for the registration callback")
	}

	unblock()
	for _, want := range []string{"REGISTER", "REFRESH"} {
		select {
		case got := <-delivered:
			if got != want {
				t.Fatalf("got event %q, want %q", got, want)
			}
		case <-time.After(time.Second):
			t.Fatalf("callback for %s did not finish", want)
		}
	}
}

func TestEventDispatcherContinuesAfterCallbackPanic(t *testing.T) {
	delivered := make(chan string, 1)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dispatcher := NewEventDispatcher(func(typ, _, _, _ string) {
		if typ == "REGISTER" {
			panic("callback failure")
		}
		delivered <- typ
	}, logger)

	dispatcher.Notify("REGISTER", "alice", "session", "")
	dispatcher.Notify("REFRESH", "alice", "session", "")
	select {
	case got := <-delivered:
		if got != "REFRESH" {
			t.Fatalf("got event %q, want REFRESH", got)
		}
	case <-time.After(time.Second):
		t.Fatal("dispatcher stopped after a callback panicked")
	}
}
