package forward

import (
	"bytes"
	"context"
	"crypto/tls"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const ednsPadding, ednsEDE = 12, 15 // RFC 7830, RFC 8914

// paddingServer is an upstream that answers with one A record, an EDE option and padding, and a record after its OPT record when
// extra is set. It has an OPT record in its reply only for a query with one, and is not safe for queries at the same time.
type paddingServer struct {
	t     *testing.T
	extra bool
	seen  [][]byte
}

func (s *paddingServer) close() {}

func (s *paddingServer) exchange(_ context.Context, wire []byte) ([]byte, error) {
	s.seen = append(s.seen, bytes.Clone(wire))
	var m dnsmessage.Message
	if err := m.Unpack(wire); err != nil {
		s.t.Errorf("the server cannot read %x: %v", wire, err)
		return nil, err
	}
	m.Response = true
	name := m.Questions[0].Name
	a := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 300}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}}}
	m.Answers = []dnsmessage.Resource{a}
	for i := range m.Additionals {
		m.Additionals[i].Body = &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: ednsEDE, Data: []byte{0, 3}}, {Code: ednsPadding, Data: make([]byte, 300)}}}
	}
	if s.extra {
		m.Additionals = append(m.Additionals, a)
	}
	return m.Pack()
}

// Scenario (#6303): a query on an encrypted transport tells nobody its length, and the padding of a server's reply ends at pfB-DNS.
//
// Given a server of each transport, when a client with EDNS and one without ask it, then an encrypted server is sent a query of 128
// bytes with its padding, a plain one the client's own query; and each client gets the answer without the padding, the first with
// the server's other options, the second without an OPT record, from the server as from the cache.
func TestAQueryToAnEncryptedServerIsPaddedAndItsReplysPaddingIsTakenOut(t *testing.T) {
	for _, tr := range []Transport{DoT, DoH3, DoH2, DoQ, UDP, TCP} {
		for _, edns := range []bool{true, false} {
			for _, extra := range []bool{false, true} {
				s := &paddingServer{t: t, extra: extra}
				r := newRouter(t, Config{Servers: []Server{{Transport: tr, Addr: netip.MustParseAddrPort("192.0.2.53:853")}}, CacheSize: 10,
					CacheMax: time.Hour}, newClock(), Seams{})
				r.dial = func(Server, netip.Addr, time.Duration, *tls.Config) client { return s }
				wire := query(t, "www.example.", dnsmessage.TypeA, edns, false)
				for _, from := range []string{"server", "cache"} {
					m := ask(t, r, wire)
					if len(m.Answers) != 1 {
						t.Fatalf("%s, edns %v, from the %s: %+v; want one answer", tr, edns, from, m)
					}
					if !tr.Encrypted() {
						continue
					}
					if !edns {
						if len(m.Additionals) != 0 && (!extra || len(m.Additionals) != 1 || m.Additionals[0].Header.Type == dnsmessage.TypeOPT) {
							t.Errorf("%s, no edns, from the %s: the client got %+v; want no OPT record", tr, from, m.Additionals)
						}
						continue
					}
					if len(m.Additionals) == 0 {
						t.Fatalf("%s, from the %s: the client got no OPT record", tr, from)
					}
					opt, ok := m.Additionals[0].Body.(*dnsmessage.OPTResource)
					if !ok || len(opt.Options) != 1 || opt.Options[0].Code != ednsEDE || !bytes.Equal(opt.Options[0].Data, []byte{0, 3}) {
						t.Errorf("%s, from the %s: the client got %+v; want the server's EDE alone", tr, from, m.Additionals[0])
					}
				}
				if len(s.seen) != 1 {
					t.Fatalf("%s: the server was asked %d times, want once", tr, len(s.seen))
				}
				sent := s.seen[0]
				if !tr.Encrypted() {
					if !bytes.Equal(sent, wire) {
						t.Errorf("%s: the server was sent %x, want the client's query %x", tr, sent, wire)
					}
					continue
				}
				var q dnsmessage.Message
				if err := q.Unpack(sent); err != nil || len(sent) != 128 || len(q.Additionals) != 1 {
					t.Fatalf("%s, edns %v: the server was sent %d bytes, %x (%v); want 128 with one OPT record", tr, edns, len(sent), sent, err)
				}
				opt := q.Additionals[0].Body.(*dnsmessage.OPTResource)
				if len(opt.Options) != 1 || opt.Options[0].Code != ednsPadding || q.Additionals[0].Header.DNSSECAllowed() != edns || q.ID != 0x4298 {
					t.Errorf("%s, edns %v: the server was sent %+v; want the client's id and DO bit, and the padding alone", tr, edns, q)
				}
			}
		}
	}
}

// Scenario (#6303): Pad brings a message to a multiple of the block, or leaves it when it cannot.
func TestPadBringsAMessageToTheBlockOrLeavesItAsItIs(t *testing.T) {
	plain, edns := query(t, "www.example.", dnsmessage.TypeA, false, false), query(t, "www.example.", dnsmessage.TypeA, true, false)
	full := len(edns) + 4 // the OPT record there, and the padding option's own code and length
	for _, c := range []struct {
		name        string
		wire        []byte
		block, want int
	}{
		{"no OPT record", plain, 128, 128},
		{"an OPT record", edns, 128, 128},
		{"no byte short of the block", edns, full, full},
		{"one byte over the block", edns, full - 1, 2 * (full - 1)},
		{"bytes after the last record", append(bytes.Clone(plain), 1, 2, 3), 128, 128},
	} {
		got := Pad(c.wire, c.block)
		var m dnsmessage.Message
		if err := m.Unpack(got); err != nil || len(got) != c.want || len(m.Additionals) != 1 || len(m.Questions) != 1 {
			t.Errorf("%s: %d bytes, %x (%v); want %d with one OPT record", c.name, len(got), got, err, c.want)
		}
	}
	afterOPT := bytes.Clone(edns)
	afterOPT[11] = 2 // a second additional record: the root's, of type 1, without data
	afterOPT = append(afterOPT, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0)
	// one record that fills the message to 4 bytes, and to 3, below the most a message holds
	filled := func(room int) []byte {
		w := bytes.Clone(edns)
		n := 65535 - room - len(w)
		w[len(w)-2], w[len(w)-1] = byte(n>>8), byte(n)
		return append(w, make([]byte, n)...)
	}
	for name, wire := range map[string][]byte{"a record after the OPT record": afterOPT, "3 bytes of room": filled(3), "a record cut short": edns[:len(edns)-1],
		"a header alone": make([]byte, 12), "nothing": nil} {
		if got := Pad(wire, 128); !bytes.Equal(got, wire) {
			t.Errorf("%s: %d bytes became %d; want the message as it was", name, len(wire), len(got))
		}
	}
	if got := Pad(filled(4), 128); len(got) != 65535 {
		t.Errorf("a message with room for an empty padding option became %d bytes, want 65535", len(got))
	}
}
