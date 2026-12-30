package main

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/crowdsec"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// These are the parts of Core beside pfB-DNS (issue #4986): a panic in one ends neither Core's process nor the part.

// panicsOnce is a function that panics the first time.
func panicsOnce(then func()) func() {
	var mu sync.Mutex
	bad := true
	return func() {
		mu.Lock()
		now := bad
		bad = false
		mu.Unlock()
		if now {
			panic("boom")
		}
		then()
	}
}

func TestABouncerWhoseStartPanicsIsStartedAgain(t *testing.T) {
	h := newCSHarness(t, map[string]any{}, true)
	h.next()                           // flush
	start, first := h.host.start, true // the worker alone calls it, and has nothing to start yet
	h.host.start = func(cfg crowdsec.Config, prev bouncer) (bouncer, error) {
		if first {
			first = false
			panic("boom")
		}
		return start(cfg, prev)
	}
	h.set(bouncerOn("https://lapi.test/"), true)
	if e := h.next(); e != "start https://lapi.test/" {
		t.Errorf("event = %q, want the bouncer started after the panic", e)
	}
}

func TestADayChangeThatPanicsIsFollowedByTheNext(t *testing.T) {
	rec := &logRecorder{}
	cleared := 0
	own := panicsOnce(func() { cleared++ })
	counters := &lane{name: "counters", logf: rec.logf, own: func([]string) { own() }}
	sunday := time.Date(2024, 3, 10, 0, 0, 0, 0, time.UTC) // the DNSBL's counters are due
	week := 7 * 24 * time.Hour
	nows := []time.Time{sunday.Add(-30 * time.Second), sunday.Add(week - 30*time.Second)}
	driveScript(t, nows, func() *time.Location { return time.UTC }, &lane{name: "metrics", logf: rec.logf}, counters, laneSettingsOver(t, dailyIPWeeklyDNSBL, rec.logf))
	if cleared != 1 {
		t.Errorf("the statistics were cleared %d times after the panic, want once; logged %q", cleared, rec.lines)
	}
}

func TestAStepAfterAnUpdateThatPanicsLeavesTheOthers(t *testing.T) {
	stateDir := scratchDir(t)
	st, err := settings.Open(stateDir, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Initialize(t.Context(), map[string]map[string]json.RawMessage{}); err != nil {
		t.Fatal(err)
	}
	f := newFakeUpdate(t)
	f.release()
	ran := make(chan struct{}, 4)
	sched, gate := newUpdates(f.path, "", "", stateDir, nil, st, newLaneSettings(st, t.Logf), t.Logf, nil, func() { panic("boom") }, func() { ran <- struct{}{} })
	t.Cleanup(gate.Stop)
	if err := sched.Start("manual", "both", "none"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ran:
	case <-time.After(watchdog):
		t.Fatal("STUCK: the step after the one that panicked never ran")
	}
}

func TestAnIPUnlockThatPanicsFailsAndTheNextIsCarriedOut(t *testing.T) {
	now := time.Unix(time.Now().Unix(), 0)
	useWallClock(t, now)
	store := tablesStore(t)
	tables := &fakeTables{}
	h := newIPHoles(store, filepath.Join(t.TempDir(), "ip-unlocks.pending"), t.Logf)
	step := panicsOnce(func() {})
	h.job = func(op, table, address string) error {
		step()
		return tables.job(op, table, address)
	}
	startHoles(t, h, store)
	unlock := func(end time.Duration) ipUnlockRequest {
		return ipUnlockRequest{Unlocks: fromTables(now.Add(end), "pfB_Abuse_v4")}
	}
	if _, err := h.set(unlock(time.Hour)); err == nil {
		t.Error("the unlock that panicked = nil, want an error")
	}
	if _, err := h.set(ipUnlockRequest{}); err != nil {
		t.Errorf("the Set after it = %v", err)
	}
	if _, err := h.set(unlock(2 * time.Hour)); err != nil || !slices.Contains(tables.did(), "punch pfB_Abuse_v4 192.0.2.1") {
		t.Errorf("the next unlock = %v, and the Outpost ran %q", err, tables.did())
	}
}

func TestATemporaryActionWhoseUndoPanicsIsUndoneAgain(t *testing.T) {
	undone := make(chan struct{})
	step := panicsOnce(func() { close(undone) })
	l := newLedger(tablesStore(t), nil, map[string]func(tempAction) error{ipUnlockKind: func(tempAction) error { step(); return nil }}, t.Logf)
	l.after = func(time.Duration) <-chan time.Time { c := make(chan time.Time, 1); c <- time.Time{}; return c }
	l.start(t.Context())
	defer l.close()
	if err := l.hold(func() error { return l.record(tempAction{Kind: ipUnlockKind, Target: "192.0.2.1", Expires: 1}) }); err != nil {
		t.Fatal(err)
	}
	select {
	case <-undone:
	case <-time.After(watchdog):
		t.Fatal("STUCK: the undo that panicked is not tried again")
	}
}

func TestTheFeedCatalogGoesOnAfterAPanic(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	rec := &logRecorder{}
	changed, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		followFeeds(ctx, nil, laneSettingsOver(t, metricsOn, rec.logf), changed, time.Hour, time.Hour) // no bundle: each step panics
	}()
	for range 2 {
		changed <- struct{}{} // taken only by a loop that goes on
	}
	cancel()
	<-done
}

func TestTheSPOAListsThatPanicLeaveCoreRunning(t *testing.T) {
	b := &csBackend{values: map[string]map[string]any{}}
	eng, st, _ := spoaOver(t, t.TempDir(), b)
	logged := make(chan string, 4)
	step := panicsOnce(func() {})
	eng.logf = func(format string, _ ...any) { step(); logged <- format }
	setSettings(b, map[string]map[string]any{"spoa": {"enabled": true}})
	if _, err := st.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case line := <-logged:
		if !strings.Contains(line, "goes on") {
			t.Errorf("logged %q, want the panic", line)
		}
	case <-time.After(watchdog):
		t.Fatal("STUCK: the panic was not logged")
	}
}

func TestTheSPOAListenerIsAskedForAgainAfterAPanic(t *testing.T) {
	process.SetSocket(filepath.Join(t.TempDir(), "outpost.sock")) // nothing listens on it
	t.Cleanup(func() { process.SetSocket("") })
	eng := newSPOAEngine(context.Background(), t.TempDir(), nil, nil)
	defer eng.close()
	var mu sync.Mutex
	lines, started := []string{}, false
	step := panicsOnce(func() {})
	o := newOutpostListeners(context.Background(), eng, func(format string, args ...any) {
		mu.Lock()
		on := started
		mu.Unlock()
		if on {
			step()
		}
		mu.Lock()
		lines = append(lines, fmt.Sprintf(format, args...))
		mu.Unlock()
	})
	defer o.stop()
	mu.Lock()
	lines, started = nil, true
	mu.Unlock()
	process.SetSocket(filepath.Join(t.TempDir(), "other.sock")) // another reason, which is logged
	o.follow()
	waitFor(t, func() bool {
		o.follow()
		mu.Lock()
		defer mu.Unlock()
		return len(lines) >= 2 && strings.Contains(lines[0], "goes on") && strings.Contains(lines[1], "cannot ask")
	})
}
