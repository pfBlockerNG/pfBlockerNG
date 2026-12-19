package dns

import (
	"slices"
	"testing"
)

// Scenario: the DoH front ends to trust are read once, when the gateway starts. A Config that removes one restarts the
// gateway, and the start that follows trusts only the front ends that remain.
func TestAFrontEndRemovedFromTheTrustedListRestartsTheGatewayWithoutIt(t *testing.T) {
	r := newApplyRig(t)
	served := func() *server {
		r.g.mu.Lock()
		defer r.g.mu.Unlock()
		return r.g.srv
	}
	opens := func() int { return len(slices.DeleteFunc(r.seen(), func(e string) bool { return e != "open" })) }

	// Given a gateway that trusts two front ends
	with := testConfig("127.0.0.1:5311")
	with.DoHTrusted = []string{"192.0.2.1/32", "198.51.100.0/24"}
	r.g.Apply(with)
	within(t, "the first start", func() bool { return served() != nil })
	first := served()
	if got := first.cfg.dohTrusted; !slices.Equal(got, with.DoHTrusted) {
		t.Fatalf("the first start trusts %v, want %v", got, with.DoHTrusted)
	}

	// When a Config that is the same but for one front end removed is applied
	without := testConfig("127.0.0.1:5311")
	without.DoHTrusted = []string{"198.51.100.0/24"}
	r.g.Apply(without)

	// Then the gateway starts again, and trusts only the front end that remains
	within(t, "a restart for the trusted list", func() bool { s := served(); return s != nil && s != first })
	if got := served().cfg.dohTrusted; !slices.Equal(got, without.DoHTrusted) {
		t.Fatalf("after the removal the gateway trusts %v, want %v", got, without.DoHTrusted)
	}
	if n := opens(); n != 2 {
		t.Fatalf("events %v: want the decider booted twice, once per start", r.seen())
	}
}
