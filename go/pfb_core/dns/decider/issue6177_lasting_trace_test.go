package decider

import (
	"net/netip"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Scenario (#6177): unlocks, locks and DNSBL Control's commands are in force. A trace that ignores what is temporary says what each client
// gets without them; the one that does not, and the client's own query, are as they were.
func TestATraceCanIgnoreWhatIsTemporary(t *testing.T) {
	b := baseline("ads.example", "spared.example", "listed.example")
	b.dns["control"], b.dns["groupPolicy"], b.dns["groupPolicyBypassList"] = true, true, listOf("cidr", parent)
	b.set.Whitelist = []string{"spared.example"}
	b.with(kid, layer("p.kid", []string{"games.example"}, func(l *Layer) { l.Set.Whitelist = []string{"listed.example"} }))
	b.with("192.0.2.77", Layer{ID: "p.bypass", Bypass: true}) // a policy without a layer
	f := b.open(t)
	control := func(command ...string) {
		t.Helper()
		if ok, text, err := f.Control(command...); !ok || err != nil {
			t.Fatal(command, text, err)
		}
	}
	check := func(when, client, name, now, lasting string) {
		t.Helper()
		for _, c := range []struct {
			ignore bool
			want   string
		}{{false, now}, {true, lasting}, {false, now}} {
			tr := f.Trace(qtypeWire(t, name+".", RR_TYPE_A), client, upstream(t), func(_ []byte, a netip.Addr) []string { return b.of[a.String()] }, c.ignore)
			got := "allowed"
			if tr.Decided.Action == "block" {
				got = "block"
			}
			if got != c.want {
				t.Errorf("%s, ignoring what is temporary %t: %s asks %s: %s, want %s", when, c.ignore, client, name, got, c.want)
			}
		}
		if got := asks(t, f, client, name, RR_TYPE_A); (got == "block") != (now == "block") {
			t.Errorf("%s: %s gets %s for %s, want %s", when, client, got, name, now)
		}
	}
	f.SetUnlocks([]dnsbl.Unlock{{Domain: "ads.example"}, {Domain: "games.example"}, {Domain: "spared.example", Lock: true}, {Domain: "listed.example", Lock: true}})
	check("unlocked", other, "ads.example", "allowed", "block")
	check("unlocked", kid, "games.example", "allowed", "block") // of a policy
	check("locked", other, "spared.example", "block", "allowed")
	check("locked", kid, "listed.example", "block", "allowed") // of a policy
	f.SetUnlocks(nil)
	check("nothing temporary", other, "ads.example", "block", "block")
	check("on the settings' bypass list", parent, "ads.example", "allowed", "allowed")
	check("in a policy that bypasses all", "192.0.2.77", "ads.example", "allowed", "allowed")
	control("addbypass", other)
	check("bypassed by a command", other, "ads.example", "allowed", "block")
	check("bypassed by a command for another client", parent, "ads.example", "allowed", "allowed")
	control("removebypass", other)
	control("disable")
	check("blocking off", other, "ads.example", "allowed", "block")
	check("blocking off", kid, "games.example", "allowed", "block")
	f.SetUnlocks([]dnsbl.Unlock{{Domain: "free.example"}}) // a new generation keeps blocking off
	check("blocking off still", other, "ads.example", "allowed", "block")
}

// Scenario (#6177): DNSBL Control turned blocking off while there was no list yet, and the first Update then brings one. A trace that
// ignores what is temporary says what the client gets once blocking is on again.
func TestATraceThatIgnoresADisableKnowsTheListsOfAnUpdateSince(t *testing.T) {
	b := baseline()
	b.dns["control"] = true
	f := b.open(t)
	if ok, text, err := f.Control("disable"); !ok || err != nil {
		t.Fatal(text, err)
	}
	b.set.Feeds = baseline("ads.example").set.Feeds
	b.write(t)
	if err := f.Reload(nil); err != nil {
		t.Fatal(err)
	}
	noPolicy := func([]byte, netip.Addr) []string { return nil }
	if tr := f.Trace(qtypeWire(t, "ads.example.", RR_TYPE_A), other, upstream(t), noPolicy, true); tr.Decided.Action != "block" {
		t.Errorf("ignoring the disable: %+v, want a block", tr.Decided)
	}
	if ok, text, err := f.Control("enable"); !ok || err != nil {
		t.Fatal(text, err)
	}
	if got := asks(t, f, other, "ads.example", RR_TYPE_A); got != "block" {
		t.Errorf("once enabled the client gets %s, want a block", got)
	}
}
