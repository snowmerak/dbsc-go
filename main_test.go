package main

import "testing"

func TestGetEventsCursor(t *testing.T) {
	for _, cursor := range []string{"-1", "invalid", "9223372036854775808"} {
		t.Run(cursor, func(t *testing.T) {
			if _, _, err := getEvents(cursor); err != errInvalidEventCursor {
				t.Fatalf("getEvents(%q) returned %v, want invalid cursor", cursor, err)
			}
		})
	}

	for _, cursor := range []string{"", "0", "1"} {
		if _, _, err := getEvents(cursor); err != nil {
			t.Errorf("getEvents(%q) returned %v", cursor, err)
		}
	}
}

func TestEventCursorContinuesAfterBufferRollover(t *testing.T) {
	var buffer eventBuffer
	for range eventLogLimit {
		buffer.append(Event{Type: "OLD"})
	}
	events, cursor := buffer.since(0)
	if len(events) != eventLogLimit || cursor != eventLogLimit {
		t.Fatalf("initial snapshot: %d events, cursor %d", len(events), cursor)
	}

	buffer.append(Event{Type: "NEW"})
	events, next := buffer.since(cursor)
	if len(events) != 1 || events[0].Type != "NEW" || next != cursor+1 {
		t.Fatalf("snapshot after rollover: got %+v, cursor %d", events, next)
	}

	events, latest := buffer.since(0)
	if len(events) != eventLogLimit || latest != next {
		t.Fatalf("snapshot before retained window: %d events, cursor %d", len(events), latest)
	}
}
