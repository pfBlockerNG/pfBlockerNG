package local

import (
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func ask(t *testing.T, tb *Table, name string, qt dnsmessage.Type) (*dnsmessage.Message, []string) {
	t.Helper()
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: qt, Class: dnsmessage.ClassINET}}}
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	out := tb.Answer(wire)
	if out == nil {
		return nil, nil
	}
	var m dnsmessage.Message
	if err := m.Unpack(out); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, rr := range m.Answers {
		switch b := rr.Body.(type) {
		case *dnsmessage.AResource:
			got = append(got, netip.AddrFrom4(b.A).String())
		case *dnsmessage.AAAAResource:
			got = append(got, netip.AddrFrom16(b.AAAA).String())
		case *dnsmessage.PTRResource:
			got = append(got, b.PTR.String())
		}
	}
	return &m, got
}

// Scenario (#4298 section 2): local names are answered with their addresses of the type asked, their addresses' PTRs with the first
// name that holds them, another type of a local name with NOERROR and no answer, and anything else not at all.
func TestTheLocalTableAnswersItsNamesAndTheirPTRs(t *testing.T) {
	tb := New([]Record{
		{Name: "NAS.home.arpa.", Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("fd00::10")}},
		{Name: "nas-alias.home.arpa", Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.10")}},
	})
	for _, c := range []struct {
		name string
		qt   dnsmessage.Type
		want []string // nil: not answered
	}{
		{"nas.home.arpa.", dnsmessage.TypeA, []string{"192.168.1.10"}},
		{"nas.home.arpa.", dnsmessage.TypeAAAA, []string{"fd00::10"}},
		{"nas.home.arpa.", dnsmessage.TypeMX, []string{}},
		{"10.1.168.192.in-addr.arpa.", dnsmessage.TypePTR, []string{"nas.home.arpa."}},
		{"0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa.", dnsmessage.TypePTR, []string{"nas.home.arpa."}},
		{"other.home.arpa.", dnsmessage.TypeA, nil},
		{"11.1.168.192.in-addr.arpa.", dnsmessage.TypePTR, nil},
	} {
		m, got := ask(t, tb, c.name, c.qt)
		switch {
		case c.want == nil && m != nil:
			t.Errorf("%s %v: answered %v, want it left to the decider", c.name, c.qt, got)
		case c.want != nil && m == nil:
			t.Errorf("%s %v: not answered, want %v", c.name, c.qt, c.want)
		case c.want != nil && (!slices.Equal(got, c.want) || m.RCode != dnsmessage.RCodeSuccess || m.ID != 7):
			t.Errorf("%s %v: %v rcode %v id %d, want %v NOERROR id 7", c.name, c.qt, got, m.RCode, m.ID, c.want)
		}
	}
}

// Scenario: a name held twice with one address (a static mapping and its own lease, two aliases) answers that address once.
func TestANameAnswersEachOfItsAddressesOnce(t *testing.T) {
	a := netip.MustParseAddr("192.168.1.20")
	tb := New([]Record{{Name: "printer.home.arpa", Addrs: []netip.Addr{a}}, {Name: "Printer.home.arpa.", Addrs: []netip.Addr{a}}})
	if _, got := ask(t, tb, "printer.home.arpa.", dnsmessage.TypeA); !slices.Equal(got, []string{"192.168.1.20"}) {
		t.Errorf("A answers %v, want 192.168.1.20 once", got)
	}
}
