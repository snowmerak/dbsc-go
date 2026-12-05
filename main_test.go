package main

import "testing"

func TestGetEventsCursor(t *testing.T) {
	for _, cursor := range []string{"-1", "invalid", "9223372036854775808"} {
		t.Run(cursor, func(t *testing.T) {
			if _, err := getEvents(cursor); err != errInvalidEventCursor {
				t.Fatalf("getEvents(%q) returned %v, want invalid cursor", cursor, err)
			}
		})
	}

	for _, cursor := range []string{"", "0", "1"} {
		if _, err := getEvents(cursor); err != nil {
			t.Errorf("getEvents(%q) returned %v", cursor, err)
		}
	}
}
