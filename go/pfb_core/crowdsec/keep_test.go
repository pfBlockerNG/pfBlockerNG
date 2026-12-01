package crowdsec

import (
	"context"
	"slices"
	"testing"
	"time"
)

// The bouncer runs in Core's process (#4303): Core stopping or restarting it is no reason to stop enforcing. Only turning
// the bouncer off empties its tables (flush), so a restart leaves no window in which banned addresses pass.

// A bouncer that starts finds what its tables hold and keeps it until its first pull replaces it.
func TestStartingKeepsWhatTheTablesHold(t *testing.T) {
	h := newHarness(t)
	h.pf.setTable("crowdsec_v4", "192.0.2.99")
	if err := h.d.setup(context.Background()); err != nil {
		t.Fatalf("setup = %v", err)
	}
	assertTable(t, h.pf, "crowdsec_v4", "192.0.2.99")
	assertTable(t, h.pf, "crowdsec_v6")
	want := []string{"-t crowdsec_v4 -T add -f /dev/null", "-t crowdsec_v6 -T add -f /dev/null", "-v -s rules"}
	if got := callStrings(h.pf.takeCalls()); !slices.Equal(got, want) {
		t.Fatalf("calls = %q; want %q", got, want)
	}
}

// A bouncer that stops leaves both tables as they are.
func TestStoppingLeavesTheTablesFull(t *testing.T) {
	h := synced(t, ok(emptyDelta))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan string, 16)
	result := make(chan error, 1)
	go func() {
		h.d.run(ctx, make(chan time.Time), nil, nil, nil, func(e string) { events <- e })
		result <- nil
	}()
	if e := nextEvent(t, events, result); e != "pull" {
		t.Fatalf("first event = %q; want the start-up pull", e)
	}
	stopRun(t, cancel, result)
	assertTable(t, h.pf, "crowdsec_v4", startupV4...)
	assertTable(t, h.pf, "crowdsec_v6", startupV6...)
	for _, c := range callStrings(h.pf.takeCalls()) {
		if slices.Contains([]string{"-t crowdsec_v4 -T flush", "-t crowdsec_v6 -T flush"}, c) {
			t.Fatalf("calls = %q; a stop flushed a table", c)
		}
	}
}
