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

// query is the wire form of a query for name, changed by edit.
func query(t *testing.T, name string, qt dnsmessage.Type, edit func(*dnsmessage.Message)) []byte {
	t.Helper()
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 7}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: qt, Class: dnsmessage.ClassINET}}}
	edit(&q)
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

// Scenario (#6542, RFC 2308 sections 3 and 5): a client may cache that a local name has no record of a type.
//
// Given a name with an IPv4 address alone, when a client asks for another type of the name or of its PTR name, then the reply has no
// answer and one SOA record, whose TTL and minimum are the TTL of the local records. An answer with a record has no SOA record.
func TestNoDataForALocalNameHasAnSOARecord(t *testing.T) {
	tb := New([]Record{{Name: "kea.lan", Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.5")}}})
	for _, c := range []struct {
		name string
		qt   dnsmessage.Type
		soas int
	}{
		{"kea.lan.", dnsmessage.TypeAAAA, 1},
		{"kea.lan.", dnsmessage.TypeMX, 1},
		{"5.1.168.192.in-addr.arpa.", dnsmessage.TypeA, 1},
		{"kea.lan.", dnsmessage.TypeA, 0},
		{"5.1.168.192.in-addr.arpa.", dnsmessage.TypePTR, 0},
	} {
		m, got := ask(t, tb, c.name, c.qt)
		if m == nil || m.RCode != dnsmessage.RCodeSuccess || len(got) != 1-c.soas || len(m.Authorities) != c.soas {
			t.Errorf("%s %v: %+v, want NOERROR with %d answers and %d authority records", c.name, c.qt, m, 1-c.soas, c.soas)
			continue
		}
		if c.soas == 0 {
			continue
		}
		rr := m.Authorities[0]
		soa, ok := rr.Body.(*dnsmessage.SOAResource)
		if !ok || rr.Header.Name.String() != c.name || rr.Header.TTL != TTL || soa.MinTTL != TTL {
			t.Errorf("%s %v: authority %+v %+v, want an SOA record of the name with TTL and minimum %d", c.name, c.qt, rr.Header, rr.Body, TTL)
		}
	}
}

// Scenario (#6542, RFC 1035 section 4.1.1): a STATUS or NOTIFY message for a local name is not answered with the address of the name.
func TestAMessageThatIsNotAQueryIsNotAnsweredFromTheLocalRecords(t *testing.T) {
	tb := New([]Record{{Name: "kea.lan", Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.5")}}})
	for _, opcode := range []dnsmessage.OpCode{2, 4} {
		if out := tb.Answer(query(t, "kea.lan.", dnsmessage.TypeA, func(m *dnsmessage.Message) { m.OpCode = opcode })); out != nil {
			t.Errorf("opcode %d: reply %x, want none", opcode, out)
		}
	}
}

// Scenario (#6542, RFC 4035 section 3.2.2): the reply has the CD flag of the query.
func TestALocalAnswerHasTheCDFlagOfTheQuery(t *testing.T) {
	tb := New([]Record{{Name: "kea.lan", Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.5")}}})
	for _, cd := range []bool{true, false} {
		var m dnsmessage.Message
		if err := m.Unpack(tb.Answer(query(t, "kea.lan.", dnsmessage.TypeA, func(m *dnsmessage.Message) { m.CheckingDisabled = cd }))); err != nil {
			t.Fatal(err)
		}
		if m.CheckingDisabled != cd || len(m.Answers) != 1 {
			t.Errorf("CD %v in the query: reply %+v, want the address and the same flag", cd, m)
		}
	}
}

// Scenario (#6542, RFC 4343): letters match whatever their case, and only ASCII letters have one. strings.ToLower makes a "k" of the
// Kelvin sign (U+212A). A space is a part of the name.
func TestALocalNameMatchesInASCIICaseOnly(t *testing.T) {
	tb := New([]Record{{Name: "kea.lan", Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.5")}}})
	if _, got := ask(t, tb, "KEA.Lan.", dnsmessage.TypeA); !slices.Equal(got, []string{"192.168.1.5"}) {
		t.Errorf("KEA.Lan.: %v, want the address", got)
	}
	for _, other := range []string{"\u212aea.lan.", " kea.lan.", "\u00a0kea.lan."} {
		if m, _ := ask(t, tb, other, dnsmessage.TypeA); m != nil {
			t.Errorf("%q: %+v, want no reply", other, m)
		}
	}
}

// Scenario (#6542): a computer that updates its own name in the DNS (RFC 2136), as one in an Active Directory domain does,
// looks for the zone of the name. It asks for the SOA record of the name, then of each name above, and takes the first SOA record it gets.
//
// Given a local name, when a client asks for its SOA record, then the reply has none in any section: the name is no zone.
func TestALocalNameIsNotAZone(t *testing.T) {
	tb := New([]Record{{Name: "pc.corp.example", Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.5")}}})
	for _, name := range []string{"pc.corp.example.", "5.1.168.192.in-addr.arpa."} {
		m, _ := ask(t, tb, name, dnsmessage.TypeSOA)
		if m == nil || m.RCode != dnsmessage.RCodeSuccess || len(m.Answers)+len(m.Authorities) != 0 {
			t.Errorf("%s SOA: %+v, want NOERROR without a record", name, m)
		}
	}
}

// Scenario (#6542, #4303): a DHCP client that names itself " fw" does not give the router's name one more address.
func TestANameWithASpaceIsNotTheNameWithoutIt(t *testing.T) {
	tb := New([]Record{{Name: "fw.lan", Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.1")}},
		{Name: " fw.lan", Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.66")}}})
	if _, got := ask(t, tb, "fw.lan.", dnsmessage.TypeA); !slices.Equal(got, []string{"192.168.1.1"}) {
		t.Errorf("fw.lan.: %v, want the router's address alone", got)
	}
}

// Scenario (#6542): BIND takes "no data" for a DS record with an SOA record of the name itself for the reply of the wrong zone, and looks
// for the servers of the zone above instead of using it.
func TestNoDataForADSRecordHasNoSOARecord(t *testing.T) {
	const typeDS = dnsmessage.Type(43)
	tb := New([]Record{{Name: "pc.corp.example", Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.5")}}})
	if m, _ := ask(t, tb, "pc.corp.example.", typeDS); m == nil || m.RCode != dnsmessage.RCodeSuccess || len(m.Answers)+len(m.Authorities) != 0 {
		t.Errorf("DS: %+v, want NOERROR without a record", m)
	}
}

// Scenario (#4357): the table knows the names above its own and above its PTR names, which exist without a record.
func TestTheTableKnowsTheNamesAboveItsOwn(t *testing.T) {
	tb := New([]Record{{Name: "Printer.Floor.home.arpa.", Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.5")}}})
	for name, want := range map[string]bool{"floor.home.arpa": true, "home.arpa": true, "1.168.192.in-addr.arpa": true,
		"printer.floor.home.arpa": false, "attic.home.arpa": false, "loor.home.arpa": false, "2.168.192.in-addr.arpa": false} {
		if got := tb.Above(name); got != want {
			t.Errorf("%s: %t, want %t", name, got, want)
		}
	}
	if (*Table)(nil).Above("home.arpa") {
		t.Error("no table has no names")
	}
}
