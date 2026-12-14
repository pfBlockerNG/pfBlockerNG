package main

import (
	"path/filepath"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// issue #1508: an Update's DNSBL build keeps every unexpired temporary unlock in dnsbl/manifest (the build's own test pins
// that), and once the Update is done pfB-DNS still lets the unlocked name through while it blocks the build's new name.
func TestAnUpdateKeepsAnUnexpiredTemporaryUnlock(t *testing.T) {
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
	wantJSON(t, h.post("SetTemporaryUnlocks", `{"requestId":"un1","unlocks":[{"domain":"locked.example","type":"DNSBL","expires":`+soon+`}]}`), 200, `{}`)
	waitFor(t, func() bool { return h.forwarded("locked.example") })

	// When an Update's build publishes the manifest, keeping the unlock, and the snapshot again, and is done
	f.release()
	built := blockingSet("locked.example", "other.example")
	built.Unlock, _ = dnsbl.Unlocks(resources.Open(store))
	if _, err := dnsbl.Publish(resources.Open(store), built); err != nil {
		t.Fatal(err)
	}
	writeSnapshot(t, h.snapshot, blockingSet("locked.example", "other.example"))
	wantJSON(t, h.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), 200, `{}`)
	h.waitFinished("manual")

	// Then the build's new name is blocked, and the unlocked name still resolves
	waitFor(t, func() bool { return h.blocked("other.example") })
	if !h.forwarded("locked.example") {
		t.Errorf("after the Update locked.example is blocked again before its expiry: %v", h.ask("locked.example", dnsmessage.TypeA))
	}
}
