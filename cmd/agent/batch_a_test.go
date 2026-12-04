package main

import (
	"testing"
)

func TestParsePTYResizeMessage(t *testing.T) {
	cols, rows, ok := parsePTYResizeMessage([]byte(`{"type":"resize","cols":132,"rows":42}`))
	if !ok || cols != 132 || rows != 42 {
		t.Fatalf("expected valid resize (132, 42), got ok=%v cols=%d rows=%d", ok, cols, rows)
	}

	// Normal shell input must not be intercepted as resize frame
	if _, _, ok := parsePTYResizeMessage([]byte("ls -la\n")); ok {
		t.Fatalf("normal shell command should not be parsed as resize frame")
	}

	// Zero dimensions should be rejected
	if _, _, ok := parsePTYResizeMessage([]byte(`{"type":"resize","cols":0,"rows":24}`)); ok {
		t.Fatalf("zero cols should be rejected")
	}
}
