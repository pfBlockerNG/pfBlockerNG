package main

import (
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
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

// rereadOwn stores own as the settings at revision, and has Core read them and the platform again.
func rereadOwn(r *clientsRig, revision int, own map[string]any) {
	r.t.Helper()
	storeOwnSettings(r.t, r.state, revision, own)
	if _, err := r.store.Reload(r.t.Context()); err != nil {
		r.t.Fatal(err)
	}
	r.changed()
}

// bypassOf is the dns settings in which DNSBL does not apply to one client address: pfB-DNS takes them from the settings, not from the snapshot.
func bypassOf(client string) map[string]any {
	return map[string]any{"groupPolicy": true, "groupPolicyBypassList": []any{map[string]any{"cidr": client}}}
}

// Scenario (#6100): a saved list of clients without DNSBL waits for an Update.
//
// GIVEN pfB-DNS serves the list that the last Update applied
// WHEN another list is saved and Core reads the settings
// THEN pfB-DNS goes on with the first one
// AND WHEN an Update has applied the new list
// THEN pfB-DNS serves that one.
func TestASavedBypassListWaitsForAnUpdate(t *testing.T) {
	holdQuarters(t)
	f := newFakeUpdate(t)
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	recordApplied(t, filepath.Join(dir, "state"), map[string]map[string]any{"dns": bypassOf("127.0.0.2")})
	h := startDNSCore(t, dir, bypassOf("127.0.0.2"), "--update-cmd", f.path)
	bypassed := func(last byte) bool {
		h.from = &net.UDPAddr{IP: net.IPv4(127, 0, 0, last)}
		return h.forwarded("blocked-a.example")
	}

	h.adapter.reply(dnsReadReply(t, 2, bypassOf("127.0.0.3"), nil))
	h.reconfigure()
	if !bypassed(2) || bypassed(3) {
		t.Errorf("before the Update: 127.0.0.2 bypasses %v, 127.0.0.3 %v; want the list of the last Update", bypassed(2), bypassed(3))
	}

	recordApplied(t, h.state, map[string]map[string]any{"dns": bypassOf("127.0.0.3")}) // as the Update writes it
	f.release()
	wantJSON(t, h.post("StartUpdate", `{"requestId":"u1","trigger":"manual"}`), 200, `{}`)
	h.waitFinished("manual")
	waitFor(t, func() bool { return !bypassed(2) && bypassed(3) })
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
	is("a first start", 0, 1)
	recordApplied(t, r.state, map[string]map[string]any{"pfbdns": zta("tag", "lan")})
	rereadOwn(r, 100, zta("enforce", ""))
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

// Scenario (#6100): a rename of the exempt alias is no change of the settings, so it does not wait: the platform renames it in the saved
// settings too, and knows it by the new name alone from then on.
func TestARenamedExemptAliasStaysExemptBeforeAnUpdate(t *testing.T) {
	exempt := func(alias string) map[string]any {
		return map[string]any{"ztaMode": "enforce", "ztaInterfaces": "lan", "ztaExempt": alias}
	}
	members := []netip.Prefix{netip.MustParsePrefix("203.0.113.8/30")}
	r := newClientsRigOf(t, loadedAliases(map[string][]netip.Prefix{"Old": members, "Other": {netip.MustParsePrefix("198.51.100.0/24")}}),
		loadedSchedules(map[string][]platform.ScheduleRange{}), exempt("Old"))
	exempts := func(when string) {
		t.Helper()
		t.Log(when)
		waitFor(t, func() bool {
			c := r.replaced.Load()
			return c != nil && slices.Equal(c.ExemptTo, members)
		})
	}
	recordApplied(t, r.state, map[string]map[string]any{"pfbdns": exempt("Old")})
	r.changed()
	exempts("before the rename")

	rereadOwn(r, 100, exempt("Other"))
	exempts("another alias is saved: it waits")

	r.document(loadedAliases(map[string][]netip.Prefix{"New": members}), loadedSchedules(map[string][]platform.ScheduleRange{}))
	rereadOwn(r, 101, exempt("New"))
	exempts("after the rename")
}

// Scenario (#6100): the first exempt alias waits like any other change.
//
// GIVEN the last Update applied Enforce without an exempt alias
// WHEN one is saved and Core reads the settings
// THEN Enforce exempts nothing.
func TestTheFirstExemptAliasWaitsForAnUpdate(t *testing.T) {
	zta := func(mode, alias string) map[string]any {
		return map[string]any{"ztaMode": mode, "ztaInterfaces": "lan", "ztaExempt": alias}
	}
	r := newClientsRigOf(t, loadedAliases(consoles), loadedSchedules(map[string][]platform.ScheduleRange{}), zta("tag", ""))
	recordApplied(t, r.state, map[string]map[string]any{"pfbdns": zta("enforce", "")})
	rereadOwn(r, 100, zta("enforce", "Consoles"))
	waitFor(t, func() bool { // Enforce shows that the settings read with the alias are in force
		c := r.replaced.Load()
		return c != nil && len(c.Enforce) > 0
	})
	if c := r.replaced.Load(); len(c.ExemptTo) != 0 {
		t.Errorf("the saved alias exempts %v", c.ExemptTo)
	}
}

// Scenario (#6100): a platform whose settings file has pfB-DNS on from the first start does not wait for an Update.
//
// GIVEN an empty state directory but for the platform's data, and a settings file with pfB-DNS on
// WHEN Core starts
// THEN pfB-DNS answers.
func TestAFirstStartOnASettingsFileServesWithoutAnUpdate(t *testing.T) {
	dir := scratchDir(t)
	if err := os.MkdirAll(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	storeOwnPlatform(t, filepath.Join(dir, "state"), freeport.Get(t), fakeResolver(t))
	file := filepath.Join(scratchDir(t), "pfblockerng.json")
	replaceFile(t, file, settingsDocument(t, 1, map[string]any{"dns": map[string]any{"pfbDnsEnabled": true}, "maintenance": map[string]any{"enabled": true},
		"pfbdns": map[string]any{"interfaces": "lo0"}}), 0o600)

	h := &dnsHost{runningCore: startCore(t, dir, append(dnsPaths(t, dir), "--settings-file", file)...)}
	waitFor(t, h.ready)
	h.addr = lastListener(t, h.runningCore)
	if got := h.ask("other.example", dnsmessage.TypeA); !slices.Equal(got, []netip.Addr{upstreamA}) {
		t.Errorf("other.example = %v, want the upstream's %v", got, upstreamA)
	}
}
