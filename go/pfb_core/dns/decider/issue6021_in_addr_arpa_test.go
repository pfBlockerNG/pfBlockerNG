package decider

import (
	"net/netip"
	"slices"
	"testing"
)

// Issue #6021: only the PTR query of a name under in-addr.arpa is a reverse lookup, so only that one skips DNSBL.
func TestAListedInAddrArpaNameIsBlockedForEveryTypeButPTR(t *testing.T) {
	const name = "host.8.8.8.in-addr.arpa"
	m := opDnsblModule(t, func(s *snapshot) {
		s.zoneDB["8.8.8.in-addr.arpa"] = &blockEntry{log: "1", index: 0, band: 1} // a zone, so DS and DNSKEY are blocked too
		opFeed(s, 0, "F", "G")
	}, nil)
	a, aaaa := name+". 3600 IN A 0.0.0.0", name+". 3600 IN AAAA ::"
	for _, tc := range slices.Concat([]qtType{{"A", RR_TYPE_A, ""}, {"AAAA", RR_TYPE_AAAA, ""}, {"ANY", RR_TYPE_ANY, ""}}, qtNonAddressTypes) {
		if tc.qtype == RR_TYPE_PTR {
			continue
		}
		answer := map[uint16][]string{RR_TYPE_A: {a}, RR_TYPE_AAAA: {aaaa}, RR_TYPE_ANY: {a, aaaa}}[tc.qtype]
		var authority []string
		if answer == nil {
			authority = []string{name + ". 3600 IN SOA " + opSOA}
		}
		q := opQstate("Host.8.8.8.in-addr.arpa.", tc.qtype, "192.0.2.1")
		opWantState(t, tc.name, opOperate(m, MODULE_EVENT_NEW, q), MODULE_FINISHED)
		opSections(t, tc.name, q, answer, authority)
		if q.noCacheStore != 1 {
			t.Errorf("%s: noCacheStore = %d, want 1", tc.name, q.noCacheStore)
		}
	}
	// The blocks above are remembered by name; the reverse lookup must not take them.
	q := opQstate(name+".", RR_TYPE_PTR, "192.0.2.1")
	opWantState(t, "PTR", opOperate(m, MODULE_EVENT_NEW, q), MODULE_WAIT_MODULE)
	if q.returnMsg != nil || q.noCacheStore != 0 {
		t.Errorf("PTR: (returnMsg, noCacheStore) = (%v, %d), want the cacheable pass-through", q.returnMsg, q.noCacheStore)
	}
}

// Issue #6021: Baseline, a policy and CNAME Validation leave a reverse lookup alone and judge every other type, and a trace says so.
func TestEveryLayerJudgesAnInAddrArpaNameUnlessPTR(t *testing.T) {
	const listed, alias = "host.8.8.8.in-addr.arpa", "alias.8.8.8.in-addr.arpa"
	b := baseline(listed, "tracker.example")
	b.dns["cnameValidation"] = true
	b.with(kid, layer("p.kid", []string{listed, "tracker.example"}, func(l *Layer) { l.DNS["cnameValidation"] = true }))
	f := b.open(t)
	base, kids := " Base DNSBL_Base][blocked]", " Kids DNSBL_Kids][blocked]"
	for _, c := range []struct {
		client, name string
		qtype        uint16
		want         string
	}{
		{other, listed, RR_TYPE_A, ":block:" + listed + "[" + listed + base + ", = :block:" + listed},
		{other, listed, RR_TYPE_PTR, "::, = ::"},
		{kid, listed, RR_TYPE_A, "p.kid:block:" + listed + "[" + listed + kids + ", ::[" + listed + base + ", = p.kid:block:" + listed},
		{kid, listed, RR_TYPE_PTR, "p.kid::, ::, = ::"},
		{other, alias, RR_TYPE_A, "::, alias :tracker.example[tracker.example" + base + ", = :block:tracker.example"},
		{other, alias, RR_TYPE_PTR, "::, = ::"},
		{kid, alias, RR_TYPE_A, "p.kid::, ::, alias p.kid:tracker.example[tracker.example" + kids + ", alias :tracker.example[tracker.example" + base + ", = p.kid:block:tracker.example"},
		{kid, alias, RR_TYPE_PTR, "p.kid::, ::, = ::"},
	} {
		fwd := func(wire []byte) []byte {
			last := opRR(t, "tracker.example. 300 IN A "+real)
			if c.qtype == RR_TYPE_PTR {
				last = opRR(t, "tracker.example. 300 IN CNAME dns.example.")
				last.Rtype = RR_TYPE_PTR // RRFromText has no PTR, whose data is a name too
			}
			return replyTo(t, wire, 0, opRR(t, c.name+". 300 IN CNAME tracker.example."), last)
		}
		got := tracesIn(t, f, c.client, c.name, c.qtype, fwd, func(_ []byte, a netip.Addr) []string { return b.of[a.String()] })
		if text := said(got); text != c.want {
			t.Errorf("%s asks %s type %d:\n got %s\nwant %s", c.client, c.name, c.qtype, text, c.want)
		}
		live := f.Resolve(qtypeWire(t, c.name+".", c.qtype), c.client, fwd, "TCP", "", "")
		if !slices.Equal(got.Reply, live) {
			t.Errorf("%s asks %s type %d: the trace ends in %x, the client gets %x", c.client, c.name, c.qtype, got.Reply, live)
		}
	}
}
