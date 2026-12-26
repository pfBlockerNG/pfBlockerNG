package main

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
)

// recordApplied writes the record that an Update leaves in the state folder of the settings that wait for one (update.DNSApplied).
func recordApplied(t *testing.T, state string, values map[string]map[string]any) {
	t.Helper()
	b, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	replaceFile(t, filepath.Join(state, "dns.applied.json"), string(b), 0o600)
}

func noAAAA(domain string) map[string]any {
	return map[string]any{"noAaaa": true, "noAaaaList": []any{map[string]any{"domain": domain}}}
}

// Scenario (#6100): a saved No AAAA list waits for an Update.
//
// GIVEN pfB-DNS serves the list that the last Update applied
// WHEN another list is saved and Core reads the settings
// THEN pfB-DNS goes on with the first one
// AND WHEN an Update has applied the new list
// THEN pfB-DNS serves that one.
func TestASavedNoAAAAListWaitsForAnUpdate(t *testing.T) {
	holdQuarters(t)
	f := newFakeUpdate(t)
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	recordApplied(t, filepath.Join(dir, "state"), map[string]map[string]any{"dns": noAAAA("old.example")})
	h := startDNSCore(t, dir, noAAAA("old.example"), "--update-cmd", f.path)
	none := func(domain string) bool { return len(h.ask(domain, dnsmessage.TypeAAAA)) == 0 }

	h.adapter.reply(dnsReadReply(t, 2, noAAAA("new.example"), nil))
	h.reconfigure()
	if !none("old.example") || none("new.example") {
		t.Errorf("before the Update: no AAAA for old.example %v, for new.example %v; want the list of the last Update", none("old.example"), none("new.example"))
	}

	recordApplied(t, h.state, map[string]map[string]any{"dns": noAAAA("new.example")}) // as the Update writes it
	f.release()
	wantJSON(t, h.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), 200, `{}`)
	h.waitFinished("manual")
	waitFor(t, func() bool { return !none("old.example") && none("new.example") })
}

// Scenario (#6100): turning DNSBL off waits for an Update too: what was blocked stays blocked until then.
func TestASavedDNSBLSwitchWaitsForAnUpdate(t *testing.T) {
	holdQuarters(t)
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	recordApplied(t, filepath.Join(dir, "state"), map[string]map[string]any{"policy/dnsbl": {"enabled": true}})
	h := startDNSCore(t, dir, nil)
	off := func(reply string) {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal([]byte(reply), &doc); err != nil {
			t.Fatal(err)
		}
		doc["settings"].(map[string]any)["policy/dnsbl"].(map[string]any)["enabled"] = false
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		h.adapter.reply(string(b))
		h.reconfigure()
	}

	off(dnsReadReply(t, 2, nil, nil))
	if !h.blocked("blocked-a.example") {
		t.Error("the save alone ended the blocking")
	}
	recordApplied(t, h.state, map[string]map[string]any{"policy/dnsbl": {"enabled": false}})
	off(dnsReadReply(t, 3, nil, nil))
	waitFor(t, func() bool { return h.forwarded("blocked-a.example") })
}

// Scenario (#6100): the Zero Trust settings wait for an Update, the protected interfaces included.
//
// GIVEN no Update has run
// THEN the settings that Core holds count: a first start does not wait for an Update
// WHEN one has, with the Mode Tag, and Enforce is saved
// THEN the Mode stays Tag until the next Update has applied Enforce.
func TestSavedZeroTrustSettingsWaitForAnUpdate(t *testing.T) {
	zta := func(mode, interfaces string) map[string]any {
		return map[string]any{"ztaMode": mode, "ztaInterfaces": interfaces}
	}
	r := newClientsRigOf(t, loadedAliases(consoles), loadedSchedules(map[string][]platform.ScheduleRange{}), zta("tag", "lan"))
	is := func(when string, enforced, protected int) {
		t.Helper()
		t.Log(when)
		waitFor(t, func() bool {
			c := r.replaced.Load()
			return c != nil && len(c.Interfaces) == protected && len(c.Enforce) == enforced
		})
	}
	reread := func(revision int, own map[string]any) {
		t.Helper()
		storeOwnSettings(t, r.state, revision, own)
		if _, err := r.store.Reload(t.Context()); err != nil {
			t.Fatal(err)
		}
		r.changed()
	}
	is("a first start", 0, 1)
	recordApplied(t, r.state, map[string]map[string]any{"pfbdns": zta("tag", "lan")})
	reread(100, zta("enforce", ""))
	if in := r.h.inputs().pfbdns; in["ztaMode"] != "tag" || in["ztaInterfaces"] != "lan" { // the firewall gets them later than this test could see
		t.Errorf("saved: pfB-DNS takes the Mode %v on %v", in["ztaMode"], in["ztaInterfaces"])
	}
	is("saved", 0, 1)
	recordApplied(t, r.state, map[string]map[string]any{"pfbdns": zta("enforce", "lan")})
	r.update()
	is("applied", 2, 1)
}

// Scenario (#6100): Core moves the old bypass list to a Group Policy once an Update has built that policy, and empties the list. The
// record of that Update still holds the list, which is over.
func TestAMigratedBypassListIsOver(t *testing.T) {
	list := map[string]any{"groupPolicy": true, "groupPolicyBypassList": []any{map[string]any{"cidr": "127.0.0.1"}}}
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	recordApplied(t, filepath.Join(dir, "state"), map[string]map[string]any{"dns": list})
	h := startDNSCore(t, dir, nil)
	if !h.blocked("blocked-a.example") {
		t.Error("the list that Core has migrated still bypasses the DNSBL")
	}
}
