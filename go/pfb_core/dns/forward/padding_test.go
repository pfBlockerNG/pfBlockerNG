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
// bytes with its padding, a plain one a query with an empty OPT record; and each client gets the answer without the padding, the first with
// the server's other options, the second without an OPT record, from the server as from the cache.
func TestAQueryToAnEncryptedServerIsPaddedAndItsReplysPaddingIsTakenOut(t *testing.T) {
	for tr, encrypted := range map[Transport]bool{DoT: true, DoH3: true, DoH2: true, DoQ: true, UDP: false, TCP: false} {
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
					if !edns {
						if len(m.Additionals) != 0 {
							t.Errorf("%s, no edns, from the %s: the client got %+v; want no additional record", tr, from, m.Additionals)
						}
						continue
					}
					if !encrypted {
						continue
					}
					if len(m.Additionals) != 1 {
						t.Fatalf("%s, from the %s: the client got %+v; want one OPT record", tr, from, m.Additionals)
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
				if !encrypted {
					if want := hopEDNS(wire); !bytes.Equal(sent, want) {
						t.Errorf("%s: the server was sent %x, want %x", tr, sent, want)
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
		{"a header alone, as of a bare error (#6551)", make([]byte, 12), 128, 128},
		{"bytes after the last record", append(bytes.Clone(plain), 1, 2, 3), 128, 128},
	} {
		got := Pad(c.wire, c.block)
		var m dnsmessage.Message
		if err := m.Unpack(got); err != nil || len(got) != c.want || len(m.Additionals) != 1 || m.Additionals[0].Header.Type != dnsmessage.TypeOPT {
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
		"nothing": nil} {
		if got := Pad(wire, 128); !bytes.Equal(got, wire) {
			t.Errorf("%s: %d bytes became %d; want the message as it was", name, len(wire), len(got))
		}
	}
	if got := Pad(filled(4), 128); len(got) != 65535 {
		t.Errorf("a message with room for an empty padding option became %d bytes, want 65535", len(got))
	}
}

// Scenario (#6303): an encrypted server's odd reply loses its padding when it can be read, and is relayed as it is when it cannot.
func TestUnpaddedTakesOddRepliesAsTheyCome(t *testing.T) {
	const a, optHead = "\x00\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x07", "\x00\x00\x29\x04\xd0\x00\x00\x80\x00"
	message := func(answers, additional byte, records string) string {
		return "\x42\x98\x81\x00\x00\x01\x00" + string(answers) + "\x00\x00\x00" + string(additional) + "\x03www\x07example\x00\x00\x01\x00\x01" + records
	}
	const padding, ede = "\x00\x0c\x00\x02\x00\x00", "\x00\x0f\x00\x02\x00\x03"
	for _, c := range []struct{ name, reply, edns, plain string }{
		{"records before the OPT record", message(1, 2, a+a+optHead+"\x00\x0c"+padding+ede), message(1, 2, a+a+optHead+"\x00\x06"+ede), message(1, 1, a+a)},
		{"no padding, and a record after the OPT record", message(1, 2, a+optHead+"\x00\x06"+ede+a), message(1, 2, a+optHead+"\x00\x06"+ede+a), message(1, 0, a)},
		{"an OPT record among the answers", message(1, 0, optHead+"\x00\x06"+padding), message(1, 0, optHead+"\x00\x06"+padding), message(1, 0, optHead+"\x00\x06"+padding)},
		{"padding that says it is longer than its record", message(1, 1, a+optHead+"\x00\x06\x00\x0c\xff\xff\x00\x00"), message(1, 1, a+optHead+"\x00\x00"), message(1, 0, a)},
		{"a record cut short", message(1, 1, a+optHead+"\x00\x07"+padding), message(1, 1, a+optHead+"\x00\x07"+padding), message(1, 1, a+optHead+"\x00\x07"+padding)},
		{"no OPT record", message(1, 1, a+a), message(1, 1, a+a), message(1, 1, a+a)},
	} {
		for i, want := range []string{c.edns, c.plain} {
			edns := i == 0
			got := unpadded([]byte(c.reply))
			if !edns {
				got = withoutOPT([]byte(c.reply))
			}
			if string(got) != want {
				t.Errorf("%s, edns %v:\ngot  %x\nwant %x", c.name, edns, got, want)
			}
		}
	}
}

// Scenario (#6538): a reply never grows over the largest DNS message, whose length is what goes before it on TCP, DoT and DoQ.
//
// Given a query with an OPT record and a reply without one, when 11 bytes of room are left, then the reply gets an OPT record; when 10 are
// left, then it stays as it is.
func TestAReplyWithoutRoomForAnOPTRecordStaysAsItIs(t *testing.T) {
	asked := query(t, "www.example.", dnsmessage.TypeA, true, false)
	reply := func(size int) []byte { // one TXT record that fills the message to size bytes
		w := query(t, "www.example.", dnsmessage.TypeTXT, false, false)
		w[2], w[7] = w[2]|0x80, 1
		n := size - len(w) - 11
		return append(append(w, 0, 0, 16, 0, 1, 0, 0, 0, 5, byte(n>>8), byte(n)), make([]byte, n)...)
	}
	for _, c := range []struct{ size, want int }{{65524, 65535}, {65525, 65525}, {65535, 65535}} {
		if got := len(PadReply(asked, reply(c.size))); got != c.want {
			t.Errorf("a reply of %d bytes became %d, want %d", c.size, got, c.want)
		}
	}
}
