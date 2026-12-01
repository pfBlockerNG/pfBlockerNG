package main

import (
	"path/filepath"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// issue #4303: an Update's DNSBL build publishes dnsbl/manifest without unlock rows, which re-locks every temporary unlock: once
// it is done pfB-DNS blocks an unlocked name again.
func TestAnUpdateReLocksTheTemporaryUnlocks(t *testing.T) {
	holdQuarters(t)
	f := newFakeUpdate(t)
	dir := scratchDir(t)
	set := blockingSet("locked.example")
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), set)
	store := filepath.Join(dir, "store")
	if _, err := dnsbl.Publish(resources.Open(store), set); err != nil {
		t.Fatal(err)
	}
	h := startDNSCore(t, dir, nil, "--update-cmd", f.path, "--resource-dir", store)
	wantJSON(t, h.post("SetTemporaryUnlocks", `{"requestId":"un1","unlocks":[{"domain":"locked.example","type":"DNSBL"}]}`), 200, `{}`)
	waitFor(t, func() bool { return h.forwarded("locked.example") })

	// When an Update's build publishes the manifest and the snapshot again, and is done
	f.release()
	if _, err := dnsbl.Publish(resources.Open(store), blockingSet("locked.example", "other.example")); err != nil {
		t.Fatal(err)
	}
	writeSnapshot(t, h.snapshot, blockingSet("locked.example", "other.example"))
	wantJSON(t, h.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), 200, `{}`)
	h.waitFinished("manual")

	// Then the unlocked name is blocked again
	waitFor(t, func() bool { return h.blocked("other.example") })
	if !h.blocked("locked.example") {
		t.Errorf("after the Update locked.example is still unlocked: %v", h.ask("locked.example", dnsmessage.TypeA))
	}
}
