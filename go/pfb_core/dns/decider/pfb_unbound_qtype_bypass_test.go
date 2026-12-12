package decider

import (
	"bytes"
	"testing"
)

// Scenario: Group Policy bypass, for every query type.
// Given a module that blocks evil.com and bypasses 192.0.2.77, when the bypassed client asks for evil.com with each
// non-address type, then Unbound answers it each time; and when another client asks the same type, the module answers
// NODATA without asking Unbound.
func TestGroupPolicyBypassesEachNonAddressTypeForItsClientOnly(t *testing.T) {
	for _, tc := range qtNonAddressTypes {
		m := opDnsblModule(t, func(s *snapshot) {
			s.zoneDB["evil.com"] = &blockEntry{log: "1", index: 0, band: 1} // an exact entry leaves DS and DNSKEY to Unbound
			opFeed(s, 0, "TestFeed", "TestGroup")
			s.gpListDB["192.0.2.77"] = 0
		}, func(s *pfbSettings) { s.gpListDB = true })
		f := newFrontend(m)
		unbound := &recorder{answer: qtSOAReply(t)}
		wire := qtypeWire(t, "evil.com.", tc.qtype)

		bypassed := f.Resolve(bytes.Clone(wire), "192.0.2.77", unbound.forward, "UDP", "", "")
		if len(unbound.wires) != 1 || bypassed == nil || len(parse(t, bypassed).Answers) != 1 {
			t.Errorf("%s, bypassed client: Unbound asked %d times, reply %v; want once, and its answer relayed", tc.name, len(unbound.wires), bypassed)
			continue
		}

		other := f.Resolve(bytes.Clone(wire), "192.0.2.10", unbound.forward, "UDP", "", "")
		qtWantNodata(t, tc.name+", the next client", other, "evil.com.")
		if len(unbound.wires) != 1 {
			t.Errorf("%s: Unbound asked %d times, want once: only the bypassed client's query goes to it", tc.name, len(unbound.wires))
		}
	}
}
