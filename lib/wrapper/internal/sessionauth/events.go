package sessionauth

import (
	"log/slog"
	"sync"
)

const maxPendingEvents = 64

type sessionEvent struct {
	typ, user, sessionID, detail string
}

// EventDispatcher delivers session events in enqueue order without delaying responses.
type EventDispatcher struct {
	callback func(typ, user, sessionID, detail string)
	logger   *slog.Logger

	mu       sync.Mutex
	pending  []sessionEvent
	draining bool
	dropped  int
}

// NewEventDispatcher returns nil when callbacks are disabled.
func NewEventDispatcher(callback func(typ, user, sessionID, detail string), logger *slog.Logger) *EventDispatcher {
	if callback == nil {
		return nil
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &EventDispatcher{callback: callback, logger: logger}
}

// Notify queues an event. A full queue drops new events rather than blocking the request.
func (d *EventDispatcher) Notify(typ, user, sessionID, detail string) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	if len(d.pending) >= maxPendingEvents {
		d.dropped++
		return
	}
	d.pending = append(d.pending, sessionEvent{typ: typ, user: user, sessionID: sessionID, detail: detail})
	if !d.draining {
		d.draining = true
		go d.drain()
	}
}

func (d *EventDispatcher) drain() {
	for {
		d.mu.Lock()
		if len(d.pending) == 0 {
			d.pending = nil
			d.draining = false
			d.mu.Unlock()
			return
		}
		event := d.pending[0]
		d.pending[0] = sessionEvent{}
		d.pending = d.pending[1:]
		dropped := d.dropped
		d.dropped = 0
		d.mu.Unlock()

		if dropped != 0 {
			d.logger.Warn("DBSC event queue full", "dropped", dropped)
		}
		d.deliver(event)
	}
}

func (d *EventDispatcher) deliver(event sessionEvent) {
	defer func() {
		if recover() != nil {
			d.logger.Error("DBSC event callback panicked", "event", event.typ)
		}
	}()
	d.callback(event.typ, event.user, event.sessionID, event.detail)
}
