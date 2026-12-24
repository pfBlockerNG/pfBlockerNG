package decider

import (
	"net/netip"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
)

// Scenario (#5932): shop.example is a CNAME of the listed tracker.example, so it is blocked, by Baseline or by a policy, on every query.
// Then its zone gives it an address of its own: the next query gets that address, and the target is still blocked.
func TestABlockThroughACNAMEEndsWithTheCNAME(t *testing.T) {
	b := baseline("tracker.example")
	b.dns["cnameValidation"] = true
	b.with(kid, layer("p.kid", []string{"tracker.example"}, func(l *Layer) { l.DNS["cnameValidation"] = true }))
	f := b.open(t)
	for _, client := range []string{kid, other} {
		for range 2 {
			if got := asks(t, f, client, "shop.example", RR_TYPE_A); got != "block" {
				t.Fatalf("%s asks for a CNAME of a listed name: %s, want a block", client, got)
			}
		}
		if got := asksDirect(t, f, client); got != real {
			t.Errorf("%s asks once the CNAME is gone: %s, want %s", client, got, real)
		}
		if got := asks(t, f, client, "shop.example", RR_TYPE_A); got != "block" {
			t.Errorf("%s asks once the CNAME is back: %s, want a block", client, got)
		}
		if got := asks(t, f, client, "tracker.example", RR_TYPE_A); got != "block" {
			t.Errorf("%s asks for the listed name: %s, want a block", client, got)
		}
	}
}

// Scenario (#5189): a client with a policy asks for shop.example, a CNAME of a name that the policy lists, while DNSBL Control has blocking off. The
// CNAME goes, and blocking comes back: shop.example is not blocked.
func TestACNAMEAnsweredWhileBlockingWasOffBlocksNothingLater(t *testing.T) {
	b := baseline()
	b.dns["control"] = true
	b.with(kid, layer("p.kid", []string{"tracker.example"}, func(l *Layer) { l.DNS["cnameValidation"] = true }))
	f := b.open(t)
	control := func(command string) {
		t.Helper()
		if ok, text, err := f.Control(command); !ok || err != nil {
			t.Fatal(text, err)
		}
	}
	control("disable")
	if got := asks(t, f, kid, "shop.example", RR_TYPE_A); got != "tracker.example "+real {
		t.Fatalf("with blocking off: %s", got)
	}
	control("enable")
	if got := asksDirect(t, f, kid); got != real {
		t.Errorf("with blocking on again and the CNAME gone: %s, want %s", got, real)
	}
	if got := asks(t, f, kid, "shop.example", RR_TYPE_A); got != "block" {
		t.Errorf("with blocking on again and the CNAME back: %s, want a block", got)
	}
}

// asksDirect is what a client gets for shop.example when the upstream answers it with the address real and no CNAME.
func asksDirect(t *testing.T, f *Frontend, client string) string {
	t.Helper()
	wire := qtypeWire(t, "shop.example.", RR_TYPE_A)
	reply := parse(t, f.Resolve(wire, client, func([]byte) []byte { return replyTo(t, wire, 0, opRR(t, "shop.example. 300 IN A "+real)) }, "UDP", "192.0.2.1", "em0"))
	if len(reply.Answers) != 1 || reply.Answers[0].Rtype != dnswire.TYPE_A {
		t.Fatalf("the answer is %+v, want one address", reply.Answers)
	}
	addr, _ := netip.AddrFromSlice(reply.Answers[0].Rdata)
	return addr.String()
}
