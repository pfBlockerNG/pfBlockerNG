package dns

import (
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/local"
)

// Scenario (#6538): each answer that pfB-DNS writes itself follows the client's EDNS: an OPT record for a query with one and none
// otherwise (RFC 6891 6.1.1), with the query's DO bit (RFC 3225 3). A query with an unknown EDNS version (RFC 6891 6.1.3) or a second OPT
// record (RFC 6891 6.1.1) gets no such answer: it goes the way of any other query, where the forwarder or Unbound refuses it. So do a zone transfer and an option
// cut short (#4401).
func TestWhatPfbDNSAnswersItselfFollowsTheEDNSOfTheQuery(t *testing.T) {
	at := netip.MustParseAddr(ddrL4)
	r := newRig(t, rigConfig{acl: aclMixed, beforeServe: func(g *gateway) {
		g.ddr = mustDDR(t, ddrTarget, ddrLoaded(t), ddrAt(ddrL4, 853), nil, nil)
		g.names = mustNames(t, "fw.example.lan", ddrL4+"="+ddrL4)
		g.records.Store(local.New([]local.Record{{Name: "nas.example.lan", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.77")}}}))
	}})
	opt := func(ttl uint32) dnsmessage.Resource {
		return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 4096, TTL: ttl},
			Body: &dnsmessage.OPTResource{}}
	}
	const do = 0x8000
	for _, c := range []struct {
		what, client, name string
		qtype              dnsmessage.Type
	}{
		{"a local record", clientAllowed, "nas.example.lan.", dnsmessage.TypeA},
		{"no data of a local record", clientAllowed, "nas.example.lan.", dnsmessage.TypeMX},
		{"the DNS name", clientAllowed, "fw.example.lan.", dnsmessage.TypeA},
		{"discovery", clientAllowed, ddrAsk, dnsmessage.TypeSVCB},
		{"no data of discovery", clientAllowed, "resolver.arpa.", dnsmessage.TypeA},
		{"a refusal", clientRefused, "example.com.", dnsmessage.TypeA},
	} {
		screen := func(opts ...dnsmessage.Resource) (disposition, []byte, []byte) {
			m := dnsmessage.Message{Header: dnsmessage.Header{ID: 0x6538, RecursionDesired: true},
				Questions:   []dnsmessage.Question{{Name: dnsmessage.MustNewName(c.name), Type: c.qtype, Class: dnsmessage.ClassINET}},
				Additionals: opts}
			wire, err := m.Pack()
			if err != nil {
				t.Fatal(err)
			}
			disp, reply := r.g.screen(netip.MustParseAddr(c.client), at, at, clientUDP, wire)
			return disp, reply, wire
		}
		for _, q := range []struct {
			with string
			opts []dnsmessage.Resource
		}{
			{"no OPT record", nil},
			{"an OPT record", []dnsmessage.Resource{opt(0)}},
			{"DO", []dnsmessage.Resource{opt(do)}},
		} {
			disp, reply, wire := screen(q.opts...)
			if disp != replyNow {
				t.Errorf("%s, a query with %s: not answered (%v)", c.what, q.with, disp)
				continue
			}
			for how, out := range map[string][]byte{"plain": reply, "encrypted": forward.PadReply(wire, reply)} {
				var got []dnsmessage.ResourceHeader
				for _, rr := range parseReply(t, out).Additionals {
					if rr.Header.Type == dnsmessage.TypeOPT {
						got = append(got, rr.Header)
					}
				}
				if len(got) != len(q.opts) || len(got) == 1 && (got[0].Class != 1232 || got[0].TTL != q.opts[0].Header.TTL) {
					t.Errorf("%s, %s, a query with %s: OPT records %+v, want %d with size 1232 and the DO bit of the query", c.what, how, q.with, got, len(q.opts))
				}
			}
		}
		if c.client == clientRefused {
			continue // refused whatever it asks
		}
		if disp, reply, _ := screen(opt(1 << 16)); disp != toDecider || reply != nil {
			t.Errorf("%s, EDNS version 1: answered (%v) %x, want it passed on", c.what, disp, reply)
		}
		if disp, reply, _ := screen(opt(0), opt(0)); disp != toDecider || reply != nil {
			t.Errorf("%s, two OPT records: answered (%v) %x, want it passed on", c.what, disp, reply)
		}
	}
	short := append(ddrQuery(t, 1, "nas.example.lan.", dnsmessage.TypeA, 1232), 0, ednsCookie, 0, 8, 1)
	short[len(short)-6] = 5 // the length of the OPT record's options
	for what, wire := range map[string][]byte{"AXFR": ddrQuery(t, 1, "nas.example.lan.", 252, 0), "IXFR": ddrQuery(t, 1, "nas.example.lan.", 251, 0), "an option cut short": short} {
		if disp, reply := r.g.screen(netip.MustParseAddr(clientAllowed), at, at, clientUDP, wire); disp != toDecider || reply != nil {
			t.Errorf("%s of a local record: answered (%v) %x, want it passed on", what, disp, reply)
		}
	}
}

// Scenario (#6538, RFC 3225 3): a server's reply without an OPT record gets one for the padding, with the DO bit of the query.
func TestTheOPTRecordOfThePaddingHasTheDOBitOfTheQuery(t *testing.T) {
	query := ddrQuery(t, 1, "example.com.", dnsmessage.TypeA, 1232)
	query[len(query)-4] |= 0x80 // DO, in the TTL of the OPT record, which is last and has no options
	bare := ddrQuery(t, 1, "example.com.", dnsmessage.TypeA, 0)
	bare[2] |= 0x80
	m := parseReply(t, forward.PadReply(query, bare))
	if len(m.Additionals) != 1 || !m.Additionals[0].Header.DNSSECAllowed() {
		t.Errorf("additionals %+v, want one OPT record with DO", m.Additionals)
	}
}
