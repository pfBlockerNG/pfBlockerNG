package crowdsec

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"testing"
	"time"
)

// runUntilPulls runs h's daemon with no pull tick until it handled n pulls, then stops it. Each early retry it asks for is
// recorded and fires at once. tick, when set, is sent once the first pull was handled.
func runUntilPulls(t *testing.T, h *harness, n int, tick bool) []time.Duration {
	t.Helper()
	var delays []time.Duration // appended by the run goroutine alone, read once it returned
	h.d.after = func(d time.Duration) <-chan time.Time {
		delays = append(delays, d)
		c := make(chan time.Time, 1)
		c <- time.Time{}
		return c
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ticks, usage, status := make(chan time.Time, 1), make(chan time.Time), make(chan time.Time)
	events := make(chan string, 64)
	result := make(chan error, 1)
	go func() { h.d.run(ctx, ticks, usage, status, nil, func(e string) { events <- e }); result <- nil }()
	for pulls := 0; pulls < n; {
		select {
		case e := <-events:
			if e == "pull" {
				pulls++
				if pulls == 1 && tick {
					ticks <- time.Time{}
				}
			}
		case <-time.After(time.Minute): // salvage watchdog only
			stopRun(t, cancel, result) // joins the loop before the test ends
			t.Fatalf("STUCK/ENVIRONMENT: %d of %d pulls handled within a minute", pulls, n)
		}
	}
	stopRun(t, cancel, result)
	return delays
}

// Scenario: the LAPI is not up yet when the bouncer starts (a boot, a restart of CrowdSec). Given start-up pulls that fail twice,
// when no pull tick comes, then the bouncer tries again after 1 s, then 2 s, and its third pull loads the bans.
func TestAFailedStartUpPullIsRetriedBeforeTheNextTick(t *testing.T) {
	h := newHarness(t, lapiReply{http.StatusBadGateway, `down`}, lapiReply{http.StatusBadGateway, `down`}, ok(startupBody))
	delays := runUntilPulls(t, h, 3, false)
	if want := []time.Duration{time.Second, 2 * time.Second}; !slices.Equal(delays, want) {
		t.Fatalf("early retries = %v, want %v", delays, want)
	}
	if !h.d.synced || h.d.lastPull.IsZero() {
		t.Fatalf("synced = %v, lastPull = %v: the third pull did not load the bans", h.d.synced, h.d.lastPull)
	}
	assertTable(t, h.pf, "crowdsec_v4", startupV4...)
	assertTable(t, h.pf, "crowdsec_v6", startupV6...)
}

// Scenario: the early retries end at the pull tick's interval. Given start-up pulls that keep failing, then the delays double
// from 1 s and stop once the next one would not come before the tick.
func TestStartUpRetriesStopAtTheTickInterval(t *testing.T) {
	h := newHarness(t, lapiReply{http.StatusBadGateway, `down`})
	delays := runUntilPulls(t, h, 5, false)
	if want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}; !slices.Equal(delays, want) {
		t.Fatalf("early retries = %v, want %v", delays, want)
	}
}

// Scenario: once a pull succeeded, a failed one waits for the tick, as before. Given a start-up pull that succeeds and a tick
// whose pull fails, then no early retry is asked for.
func TestAFailedPullAfterTheFirstSuccessWaitsForTheTick(t *testing.T) {
	h := newHarness(t, ok(startupBody), lapiReply{http.StatusBadGateway, `down`})
	if delays := runUntilPulls(t, h, 2, true); len(delays) != 0 {
		t.Fatalf("early retries = %v, want none", delays)
	}
}

// Scenario: the bouncer Core starts retries early on its own clock. Given a LAPI whose first pull fails, then the bouncer has
// pulled successfully well before its 10 s tick.
func TestAStartedBouncerRetriesItsFirstPullEarly(t *testing.T) {
	lapi := newStubLAPI(t, lapiReply{http.StatusBadGateway, `down`}, ok(startupBody))
	b, err := start(*testConfig(t, lapi.srv.URL+"/"), textPort(io.Discard), new(slog.LevelVar), newFakeTables(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Stop()
	deadline := time.Now().Add(interval / 2)
	for b.d.status.Load().LastPull == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("no successful pull within %s of the start", interval/2)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Scenario: a retry is still pending when another pull starts (review of #4391: failures at 0, 1, 3 and 7 s arm one for 15 s,
// and the 10 s tick's pull succeeds). Given a failed start-up pull whose retry has not fired, when the tick's pull succeeds and
// the retry's time then comes, then no further pull is made.
func TestAPendingRetryIsDroppedWhenAnotherPullStarts(t *testing.T) {
	h := newHarness(t, lapiReply{http.StatusBadGateway, `down`}, ok(startupBody))
	retry := make(chan time.Time, 1)
	h.d.after = func(time.Duration) <-chan time.Time { return retry }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ticks, usage, status := make(chan time.Time, 1), make(chan time.Time), make(chan time.Time)
	events := make(chan string, 64)
	result := make(chan error, 1)
	go func() { h.d.run(ctx, ticks, usage, status, nil, func(e string) { events <- e }); result <- nil }()
	wait := func(want string) {
		t.Helper()
		for {
			select {
			case e := <-events:
				if e == want {
					return
				}
			case <-time.After(time.Minute): // salvage watchdog only
				stopRun(t, cancel, result) // joins the loop before the test ends
				t.Fatalf("STUCK/ENVIRONMENT: no %q event within a minute", want)
			}
		}
	}
	wait("pull") // the start-up pull failed and armed the retry
	ticks <- time.Time{}
	wait("pull") // the tick's pull succeeded
	retry <- time.Time{}
	quiet := time.After(300 * time.Millisecond) // a pull the retry started would end well within this against the local stub
	for done := false; !done; {
		select {
		case e := <-events:
			if e == "pull" {
				t.Fatal("the pending retry made a pull after the tick's pull had succeeded")
			}
		case <-quiet:
			done = true
		}
	}
	stopRun(t, cancel, result)
}
