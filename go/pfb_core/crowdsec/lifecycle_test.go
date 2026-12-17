package crowdsec

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// A real Bouncer, over tables that record their calls: it creates its tables, pulls, checks them after a filter reload, and
// leaves them alone when it stops.
func TestABouncerRunsItsLifecycle(t *testing.T) {
	tables := newFakeTables()
	var calls []string
	read := func() string {
		calls = append(calls, callStrings(tables.takeCalls())...)
		return strings.Join(calls, "\n") + "\n"
	}
	out := &lockedWriter{w: &bytes.Buffer{}}
	logged := func() string { out.mu.Lock(); defer out.mu.Unlock(); return out.w.(*bytes.Buffer).String() }
	lapi := newStubLAPI(t, ok(startupBody))
	b, err := start(Config{APIURL: lapi.srv.URL + "/", APIKey: testKey}, textPort(out), new(slog.LevelVar), tables, nil)
	if err != nil {
		t.Fatal(err)
	}
	stopped := false
	defer func() {
		if !stopped {
			b.Stop()
		}
	}()
	if got := read(); !strings.HasPrefix(got, "ensure crowdsec_v4\nensure crowdsec_v6\n") {
		t.Fatalf("table calls at the start = %q; want both tables created first", got)
	}
	until := func(what string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(time.Minute); !done(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("STUCK/ENVIRONMENT: %s not within a minute; log:\n%s\ntable calls:\n%s", what, logged(), read())
			}
		}
	}
	until("the first pull", func() bool { st := b.Status(); return st != nil && st.LastPull != 0 })

	b.FilterReloaded()
	until("the check after the filter reload", func() bool { return strings.Contains(logged(), "filter reloaded: checking the tables") })

	b.Stop()
	stopped = true
	select {
	case <-b.Done():
	default:
		t.Fatal("Done is open after Stop")
	}
	if got := read(); strings.Contains(got, "flush ") {
		t.Fatalf("table calls = %q; a stop emptied a table", got)
	}
}
