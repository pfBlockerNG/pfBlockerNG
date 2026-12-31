package update

import (
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// Issue #6328: a Hold is Core's own short write (the end of a temporary unlock, the trim of the logs), not an Update. An Update
// asked for meanwhile was refused as if one ran.
//
// GIVEN a Hold at work
// WHEN an Update is asked for
// THEN Start waits for the Hold, and the Update then runs.
func TestAnUpdateAskedForDuringAHoldStartsWhenItEnds(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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

// A Hold can last: an IP unlock's has the Outpost change one table after the other. The page that asks for an Update waits 5 s for
// Core's answer, and tells the admin that none started without one.
//
// GIVEN a Hold that outlasts holdWait
// WHEN Updates are asked for
// THEN each is refused by the time the Hold is holdWait old, not once per caller, with a reason that names no Update; one asked for after
// the Hold starts.
func TestAnUpdateDoesNotWaitLongerThanItsClientForAHold(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHold()
		g := newGate(t, h.run, nil)
		held, end := make(chan struct{}), make(chan struct{})
		go func() { _ = g.Hold(func() error { close(held); <-end; return nil }) }()
		<-held
		began := time.Now()
		for range 2 {
			err := g.Start(Request{Trigger: "manual"}, nil)
			if !errors.Is(err, ErrRunning) || strings.Contains(err.Error(), ErrRunning.Error()) {
				t.Errorf("Start during a long Hold = %v, want a refusal callers treat as ErrRunning that does not claim an Update runs", err)
			}
		}
		if waited := time.Since(began); waited != 3*time.Second {
			t.Errorf("the two Starts took %v, want 3s in total", waited)
		}
		close(end)
		synctest.Wait()
		if err := g.Hold(func() error { return nil }); err != nil {
			t.Errorf("a Hold after the refused Updates = %v, want it to run: they no longer wait", err)
		}
		if err := g.Start(Request{Trigger: "manual"}, nil); err != nil {
			t.Errorf("Start after the Hold = %v", err)
		}
		h.finish(t, nil)
	})
}

// GIVEN an Update that waits for a Hold
// WHEN it is woken and the gate is held again, as when another Hold follows at once
// THEN it goes on waiting.
func TestAnUpdateWokenWhileAHoldRunsGoesOnWaiting(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newHold()
		g := newGate(t, h.run, nil)
		held, end := make(chan struct{}), make(chan struct{})
		go func() { _ = g.Hold(func() error { close(held); <-end; return nil }) }()
		<-held
		answer := make(chan error, 1)
		go func() { answer <- g.Start(Request{Trigger: "manual"}, nil) }()
		synctest.Wait()
		g.unheld.Broadcast()
		synctest.Wait()
		select {
		case err := <-answer:
			t.Errorf("Start answered %v while a Hold ran", err)
			answer <- err
		default:
		}
		close(end)
		if err := <-answer; err != nil {
			t.Errorf("Start = %v after the Hold", err)
		}
		h.finish(t, nil)
	})
}

// Several unlocks can end together: their Holds queue on the ledger's lock, so the next one asks for the gate as the one before gives it back.
//
// GIVEN an Update that waits for the first of several Holds that follow each other
// WHEN that Hold ends
// THEN the Update is next, and the Hold that asks meanwhile is refused as while an Update runs.
func TestAnUpdateThatWaitsComesBeforeTheNextHold(t *testing.T) {
	t.Parallel()
	for range 50 {
		synctest.Test(t, func(t *testing.T) {
			h := newHold()
			g := newGate(t, h.run, nil)
			turn := make(chan struct{}, 1) // as the ledger's lock
			first := make(chan struct{})
			hold := func(began chan struct{}) error {
				turn <- struct{}{}
				defer func() { <-turn }()
				return g.Hold(func() error {
					if began != nil {
						close(began)
					}
					time.Sleep(time.Second)
					return nil
				})
			}
			go func() { _ = hold(first) }()
			<-first
			next := make(chan error, 3)
			for range cap(next) {
				go func() { next <- hold(nil) }()
			}
			began := time.Now()
			if err := g.Start(Request{Trigger: "manual"}, nil); err != nil || time.Since(began) != time.Second {
				t.Errorf("Start = %v after %v, want the Update to start as the first Hold ends", err, time.Since(began))
			}
			for range cap(next) {
				if err := <-next; !errors.Is(err, ErrRunning) || errors.Is(err, ErrHeld) {
					t.Errorf("a Hold that followed = %v, want ErrRunning and not ErrHeld", err)
				}
			}
			h.finish(t, nil)
			synctest.Wait()
			if err := g.Hold(func() error { return nil }); err != nil {
				t.Errorf("a Hold after that Update = %v, want it to run: no Update waits any more", err)
			}
		})
		if t.Failed() {
			return
		}
	}
}
