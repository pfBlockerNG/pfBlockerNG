package forward

import (
	"bytes"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Scenario: a query that the forwarder cannot read in full is refused, not sent on.
//
// Given a query whose question name is a compression pointer, no reply could be matched to it, so its server would count as
// down; and given one whose EDNS options are cut short, its client subnet could not be taken out, so a reply for that subnet
// would be cached for every client. When it is asked, then it gets FORMERR and the server is not asked. A name with a dot
// inside a label is unusual, not unreadable: it is still sent.
func TestAQueryTheForwarderCannotReadIsRefused(t *testing.T) {
	server := newPlainServer(t, aRecord("192.0.2.7", 300))
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: server.addr}}, CacheSize: 10, CacheMax: time.Hour}, newClock(), Seams{})
	header := func(additional byte) []byte { return []byte{0x42, 0x98, 1, 0, 0, 1, 0, 0, 0, 0, 0, additional} }
	pointer := append(header(0), 0xc0, 0x05, 0, 1, 0, 1) // into the header, where a name of one label begins
	subnet := []byte{0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2}
	cut := asked(0x0100, 1, 1, 0, 0, 1, []byte{0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 15}, subnet, []byte{0, 10, 0, 8})
	for name, wire := range map[string][]byte{"a compressed question": pointer, "options cut short": cut} {
		if m := ask(t, r, wire); m.RCode != dnsmessage.RCodeFormatError || server.asked.Load() != 0 {
			t.Errorf("%s: %v after %d exchanges, want FORMERR and none", name, m.RCode, server.asked.Load())
			server.asked.Store(0)
		}
	}
	whole := asked(0x0100, 1, 1, 0, 0, 1, []byte{0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 11}, subnet)
	if m := ask(t, r, whole); len(m.Answers) != 1 {
		t.Errorf("a query with a whole subnet option got %v and %d answers", m.RCode, len(m.Answers))
	}
	dotted := append(header(0), "\x03a.b\x07example\x00\x00\x01\x00\x01"...)
	if _, refused := refuse(dotted); refused {
		t.Error("a name with a dot inside a label is refused")
	}
}

// Scenario: the client's subnet leaves a query whatever its name holds.
//
// Given a query for a name with a dot inside a label, as a printer's service name has, with a client subnet between two other
// EDNS options, when it is sent on, then the subnet is gone, and the rest of it is as the client sent it.
func TestTheSubnetIsTakenOutOfAQueryWithADotInALabel(t *testing.T) {
	cookie, nsid := []byte{0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8}, []byte{0, 3, 0, 0}
	subnet := []byte{0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2}
	query := func(options ...[]byte) []byte {
		data := bytes.Join(options, nil)
		wire := append([]byte{0x42, 0x98, 1, 0x10, 0, 1, 0, 0, 0, 0, 0, 1}, "\x07LJ 4.5x\x04_ipp\x07example\x00\x00\x21\x00\x01"...)
		return append(append(wire, 0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, byte(len(data))), data...)
	}
	sent := query(cookie, subnet, nsid)
	if _, refused := refuse(sent); refused {
		t.Fatal("the query is refused")
	}
	if got, want := withoutECS(sent), query(cookie, nsid); !bytes.Equal(got, want) {
		t.Errorf("sent on:\n%x, want\n%x", got, want)
	}
}
