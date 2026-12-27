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
