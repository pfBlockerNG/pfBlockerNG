package update

import (
	"errors"
	"testing"
	"testing/synctest"
)

// Issue #6328: a Hold is Core's own short write (the end of a temporary unlock, the trim of the logs), not an Update. An Update
// asked for meanwhile was refused as if one ran.
//
// GIVEN a Hold at work
// WHEN an Update is asked for
// THEN Start waits for the Hold, and the Update then runs.
func TestAnUpdateAskedForDuringAHoldStartsWhenItEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHold()
		g := newGate(t, h.run, nil)
		held, end := make(chan struct{}), make(chan struct{})
		var holdErr error
		go func() { holdErr = g.Hold(func() error { close(held); <-end; return nil }) }()
		<-held
		answer := make(chan error, 1)
		go func() { answer <- g.Start(Request{Trigger: "manual"}, nil) }()
		synctest.Wait()
		select {
		case err := <-answer:
			t.Errorf("Start during a Hold answered %v before the Hold ended", err)
			answer <- err
		default:
		}
		close(end)
		if err := <-answer; err != nil {
			t.Fatalf("Start during a Hold = %v, want the Update to start after it", err)
		}
		if err := g.Start(Request{Trigger: "manual"}, nil); !errors.Is(err, ErrRunning) {
			t.Errorf("a second Start while that Update runs = %v, want ErrRunning", err)
		}
		h.finish(t, nil)
		synctest.Wait()
		if holdErr != nil {
			t.Errorf("Hold = %v", holdErr)
		}
	})
}

// GIVEN an Update that waits for a Hold
// WHEN Core stops
// THEN the Update is refused with ErrStopped: it does not start as Core goes down.
func TestAnUpdateWaitingForAHoldIsRefusedOnceTheGateStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHold()
		g := newGate(t, h.run, nil)
		held, end := make(chan struct{}), make(chan struct{})
		go func() { _ = g.Hold(func() error { close(held); <-end; return nil }) }()
		<-held
		answer := make(chan error, 1)
		go func() { answer <- g.Start(Request{Trigger: "manual"}, nil) }()
		synctest.Wait()
		go g.Stop()
		if err := <-answer; !errors.Is(err, ErrStopped) { // while the Hold still runs
			t.Errorf("Start = %v once the gate stopped, want ErrStopped", err)
		}
		close(end)
	})
}
