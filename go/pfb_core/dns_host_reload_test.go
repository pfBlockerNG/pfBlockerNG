package main

import (
	"path/filepath"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// issue #4303: an Update that leaves the settings as they were keeps what the DNSBL control commands changed at runtime (here a
// client's bypass): only settings that changed replace the ones served, as a settings notice does.
func TestAnUpdateWithTheSameSettingsKeepsARuntimeControlChange(t *testing.T) {
	holdQuarters(t)
	f := newFakeUpdate(t)
	dir := scratchDir(t)
	set := blockingSet("locked.example")
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), set)
	adapter := newFakeAdapter(t, readReply(t, 1, map[string]any{"control": true, "controlLegacy": true}))
	h := startDNSCore(t, dir, "--update-cmd", f.path, "--settings-backend-cmd", adapter.path)
	if !h.blocked("locked.example") {
		t.Fatalf("before: locked.example is not blocked: %v", h.ask("locked.example", dnsmessage.TypeA))
	}

	// Given this client (loopback) put on the Group Policy bypass at runtime by a control command
	h.ask("python_control.addbypass.127-0-0-1", dnsmessage.TypeTXT)
	if !h.forwarded("locked.example") {
		t.Fatalf("the control command did not bypass the DNSBL: %v", h.ask("locked.example", dnsmessage.TypeA))
	}

	// When an Update writes its snapshot and is done, with the settings unchanged
	writeSnapshot(t, h.snapshot, set)
	f.release()
	wantJSON(t, h.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), 200, `{}`)
	h.waitFinished("manual")
	waitFor(t, func() bool { loaded, _ := h.loads(); return loaded >= 2 })

	// Then the bypass stays
	if !h.forwarded("locked.example") {
		t.Errorf("the Update undid the runtime bypass: %v", h.ask("locked.example", dnsmessage.TypeA))
	}
}

// issue #4303: an Update that wrote no new snapshot (an IP-only run, nothing changed) loads nothing: a load holds a second
// generation beside the one served.
func TestAnUpdateLoadsTheSnapshotOnlyWhenItWroteANewOne(t *testing.T) {
	holdQuarters(t)
	f := newFakeUpdate(t)
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("old.example"))
	h := startDNSCore(t, dir, "--update-cmd", f.path)
	f.release()

	// When one Update writes no snapshot, and the next one writes a new one
	wantJSON(t, h.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), 200, `{}`)
	h.waitFinished("manual")
	writeSnapshot(t, h.snapshot, blockingSet("new.example"))
	wantJSON(t, h.post("StartUpdate", `{"requestId":"u2","trigger":"manual"}`), 200, `{}`)
	waitFor(t, func() bool { return h.blocked("new.example") })

	// Then the snapshot was loaded at start and once more, for the new one
	if loaded, _ := h.loads(); loaded != 2 {
		t.Errorf("the snapshot was loaded %d times, want 2 (at start, and after the Update that wrote it); Core's log:\n%s", loaded,
			h.stderr.String())
	}
}
