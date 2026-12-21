package dns

import (
	"strings"
	"testing"
	"time"
)

// The floor of a limit's line is limitLogInterval exactly: a burst just inside the interval after the last line is not
// logged, one at its end is, and the interval then starts again from that line.
func TestALimitLineFloorEndsExactlyAtTheInterval(t *testing.T) {
	logs := &capturedLog{}
	clock := newStepClock()
	l := newConnLimit("Test", 1)
	l.floor.now = clock.read
	lines := func() int { return strings.Count(logs.joined(), "Test client limit") }
	round := func() {
		t.Helper()
		if !l.take(logs.logf) {
			t.Fatal("a limit of 1 refused its first slot")
		}
		if l.take(logs.logf) {
			t.Fatal("a limit of 1 granted a second slot")
		}
		l.release()
	}
	round()
	clock.advance(limitLogInterval - time.Nanosecond)
	round()
	if n := lines(); n != 1 {
		t.Fatalf("a burst 1 ns inside the interval brought the lines to %d, want 1", n)
	}
	clock.advance(time.Nanosecond)
	round()
	if n := lines(); n != 2 {
		t.Fatalf("a burst at the end of the interval brought the lines to %d, want 2", n)
	}
	clock.advance(limitLogInterval - time.Nanosecond)
	round()
	if n := lines(); n != 2 {
		t.Fatalf("the interval restarts at the second line: a burst 1 ns inside it brought the lines to %d, want 2", n)
	}
}
