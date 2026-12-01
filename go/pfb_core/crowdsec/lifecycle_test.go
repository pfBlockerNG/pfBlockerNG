package crowdsec

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A real Bouncer, over a pfctl that records its commands: it creates its tables, pulls, checks them after a filter reload, and
// leaves them alone when it stops.
func TestABouncerRunsItsLifecycle(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	pfctlBin, device := filepath.Join(dir, "pfctl"), filepath.Join(dir, "pf")
	if err := os.WriteFile(pfctlBin, []byte("#!/bin/sh\necho \"$*\" >> "+calls+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(device, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	read := func() string { data, _ := os.ReadFile(calls); return string(data) }
	out := &lockedWriter{w: &bytes.Buffer{}}
	logged := func() string { out.mu.Lock(); defer out.mu.Unlock(); return out.w.(*bytes.Buffer).String() }
	lapi := newStubLAPI(t, ok(startupBody))
	b, err := start(Config{APIURL: lapi.srv.URL + "/", APIKey: testKey}, out, nil, pfctlBin, device)
	if err != nil {
		t.Fatal(err)
	}
	stopped := false
	defer func() {
		if !stopped {
			b.Stop()
		}
	}()
	if got := read(); !strings.HasPrefix(got, "-t crowdsec_v4 -T add -f /dev/null\n-t crowdsec_v6 -T add -f /dev/null\n") {
		t.Fatalf("pfctl calls at the start = %q; want both tables created first", got)
	}
	until := func(what string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(time.Minute); !done(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("STUCK/ENVIRONMENT: %s not within a minute; log:\n%s\npfctl calls:\n%s", what, logged(), read())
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
	if strings.Contains(read(), "-T flush") || strings.Contains(read(), "-T kill") {
		t.Fatalf("pfctl calls = %q; a stop emptied a table", read())
	}
}
