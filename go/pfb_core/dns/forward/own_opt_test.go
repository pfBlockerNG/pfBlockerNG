package forward

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
)

// optServer is an upstream that answers with an OPT record of its own: 4096 bytes, an extended error code, an unassigned flag bit, no DO
// bit, and the option ede. It is not safe for queries at the same time.
type optServer struct {
	t    *testing.T
	seen []*dnswire.Message
}

var ede = []byte{0, 15, 0, 2, 0, 3} // an extended DNS error, RFC 8914

func (s *optServer) close() {}

func (s *optServer) exchange(_ context.Context, wire []byte) ([]byte, error) {
	m, err := dnswire.Parse(wire)
	if err != nil {
		s.t.Errorf("the server cannot read %x: %v", wire, err)
		return nil, err
	}
	s.seen = append(s.seen, &dnswire.Message{Questions: m.Questions, Additional: m.Additional})
	m.Flags |= dnswire.QR
	m.Answers = []dnswire.RR{{Name: m.Questions[0].Name, Rtype: 1, Rclass: 1, TTL: 300, Rdata: []byte{192, 0, 2, 7}}}
	opt := dnswire.MakeOpt(4096, false, nil)
	opt.TTL, opt.Rdata = 0x01000001, ede
	m.Additional = []dnswire.RR{opt}
	return dnswire.Encode(m)
}

// withFlags is a query for www.example. with an OPT record of 4096 bytes and flags, with none for a nil one.
func withFlags(flags *uint32) []byte {
	wire := []byte("\x42\x98\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x00\x00\x01\x00\x01")
	if flags == nil {
		return wire
	}
	wire[11] = 1
	return append(wire, 0, 0, 41, 16, 0, 0, 0, byte(*flags>>8), byte(*flags), 0, 0)
}

// Scenario (#6551, RFC 6891 section 6.1.1 and section 7): the OPT record is between two neighbours. A server gets pfB-DNS's, for a client
// without one too, and a client gets pfB-DNS's when it sent one. CO is the flag bit of RFC 9824 section 3.5.
//
// Given a reply cache, when clients without EDNS, with it, with the DO bit and with the CO bit ask the same, from the server and again from
// the cache, then the server is asked once without the DO bit and once with it, and it never sees another flag; and each client gets an OPT
// record of 1232 bytes with its own DO bit alone and the server's error code and option, or none when it sent none.
func TestTheOPTRecordIsOfPfBDNSOnBothSides(t *testing.T) {
	flags := func(f uint32) *uint32 { return &f }
	clients := []*uint32{nil, flags(0x4000), flags(0), flags(0xc000), flags(0x8000), nil}
	for _, tr := range []Transport{UDP, TCP, DoT, DoH3, DoH2, DoQ} {
		s := &optServer{t: t}
		r := newRouter(t, Config{Servers: []Server{{Transport: tr, Addr: netip.MustParseAddrPort("192.0.2.53:53")}}, CacheSize: 10, CacheMax: time.Hour}, newClock(), Seams{})
		r.dial = func(Server, netip.Addr, time.Duration, *tls.Config) client { return s }
		for i, f := range clients {
			m, err := dnswire.Parse(r.Exchange(t.Context(), withFlags(f), nil))
			if err != nil || len(m.Answers) != 1 {
				t.Fatalf("%s, client %d: %+v (%v), want one answer", tr, i, m, err)
			}
			if f == nil {
				if len(m.Additional) != 0 {
					t.Errorf("%s, client %d sent no OPT record and got %+v", tr, i, m.Additional)
				}
			} else if len(m.Additional) != 1 || m.Additional[0].Rtype != dnswire.TYPE_OPT || m.Additional[0].Rclass != 1232 || m.Additional[0].TTL != 0x01000000|*f&0x8000 ||
				!bytes.Equal(m.Additional[0].Rdata, ede) {
				t.Errorf("%s, client %d with the flags %#x got %+v, want an OPT record of 1232 bytes with its DO bit alone and what the server said", tr, i, *f, m.Additional)
			}
		}
		var saw []uint32
		for _, q := range s.seen {
			if len(q.Additional) != 1 || q.Additional[0].Rtype != dnswire.TYPE_OPT || q.Additional[0].Rclass != 1232 {
				t.Fatalf("%s: the server got %+v, want an OPT record of 1232 bytes", tr, q.Additional)
			}
			saw = append(saw, q.Additional[0].TTL)
		}
		if !slices.Equal(saw, []uint32{0, 0x8000}) {
			t.Errorf("%s: the server got queries with the flags %#x, want one without the DO bit and one with it", tr, saw)
		}
	}
}

// Scenario (#6551, RFC 6891 section 7): a server that does not know EDNS answers FORMERR or NOTIMP to an OPT record, with the question or as
// a bare header. It is asked again without the record. An error of a server that knows EDNS, which has the record in its reply, stands.
func TestAServerWithoutEDNSIsAskedAgainWithoutTheOPTRecord(t *testing.T) {
	for _, tr := range []Transport{UDP, TCP} {
		for _, rcode := range []dnsmessage.RCode{dnsmessage.RCodeFormatError, dnsmessage.RCodeNotImplemented} {
			for _, bare := range []bool{false, true} {
				server := newPlainServer(t, func(q dnsmessage.Message) dnsmessage.Message {
					if len(q.Additionals) == 0 {
						return aRecord("192.0.2.1", 60)(q)
					}
					m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RCode: rcode}, Questions: q.Questions}
					if bare {
						m.Questions = nil
					}
					return m
				})
				for _, edns := range []bool{false, true} {
					r := newRouter(t, Config{Servers: []Server{{Transport: tr, Addr: server.addr}}}, newClock(), Seams{}) // no connection kept
					server.asked.Store(0)
					m := ask(t, r, query(t, "www.example.", dnsmessage.TypeA, edns, false))
					if m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 1 || (len(m.Additionals) == 1) != edns || server.asked.Load() != 2 {
						t.Errorf("%s, %v, without a question %t, a client with EDNS %t: %+v after %d queries, want the answer after 2", tr, rcode, bare, edns, m, server.asked.Load())
					}
				}
			}
		}
		server := newPlainServer(t, func(q dnsmessage.Message) dnsmessage.Message {
			return dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RCode: dnsmessage.RCodeNotImplemented}, Questions: q.Questions, Additionals: q.Additionals}
		})
		r := newRouter(t, Config{Servers: []Server{{Transport: tr, Addr: server.addr}}}, newClock(), Seams{})
		if m := ask(t, r, query(t, "www.example.", dnsmessage.TypeA, false, false)); m.RCode != dnsmessage.RCodeNotImplemented || server.asked.Load() != 1 {
			t.Errorf("%s, a server that knows EDNS: %+v after %d queries, want its NOTIMP after 1", tr, m, server.asked.Load())
		}
	}
}

// refusingServer answers FORMERR to every query, without an OPT record.
type refusingServer struct{ sizes []int }

func (s *refusingServer) close() {}

func (s *refusingServer) exchange(_ context.Context, wire []byte) ([]byte, error) {
	s.sizes = append(s.sizes, len(wire))
	m, err := dnswire.Parse(wire)
	if err != nil {
		return nil, err
	}
	return dnswire.Encode(&dnswire.Message{ID: m.ID, Flags: dnswire.QR | dnswire.RCODE_FORMERR, Questions: m.Questions})
}

// Scenario (#6551, #6303): the padding is in the OPT record, so an encrypted server is never asked without it.
func TestAnEncryptedServerIsNeverAskedWithoutPadding(t *testing.T) {
	s := &refusingServer{}
	r := newRouter(t, Config{Servers: []Server{{Transport: DoT, Addr: netip.MustParseAddrPort("192.0.2.53:853")}}}, newClock(), Seams{})
	r.dial = func(Server, netip.Addr, time.Duration, *tls.Config) client { return s }
	if m := ask(t, r, query(t, "www.example.", dnsmessage.TypeA, false, false)); m.RCode != dnsmessage.RCodeFormatError || !slices.Equal(s.sizes, []int{128}) {
		t.Errorf("%+v after queries of %v bytes, want the FORMERR after one of 128", m, s.sizes)
	}
}

// Scenario (#6551): the first server does not know EDNS and has no answer. The next one is asked with the OPT record all the same.
func TestTheServerAfterOneWithoutEDNSGetsTheOPTRecord(t *testing.T) {
	first := newPlainServer(t, func(q dnsmessage.Message) dnsmessage.Message {
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RCode: dnsmessage.RCodeServerFailure}, Questions: q.Questions}
		if len(q.Additionals) != 0 {
			m.RCode = dnsmessage.RCodeFormatError
		}
		return m
	})
	var records atomic.Int32
	second := newPlainServer(t, func(q dnsmessage.Message) dnsmessage.Message {
		records.Store(int32(len(q.Additionals)))
		return aRecord("192.0.2.1", 60)(q)
	})
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: first.addr}, {Transport: UDP, Addr: second.addr}}}, newClock(), Seams{})
	if m := ask(t, r, query(t, "www.example.", dnsmessage.TypeA, false, false)); len(m.Answers) != 1 || first.asked.Load() != 2 || records.Load() != 1 {
		t.Errorf("%+v, the first server asked %d times, the second with %d OPT records; want its answer, 2 and 1", m, first.asked.Load(), records.Load())
	}
}

// Scenario (#6551, RFC 6891 section 7): an error without the question, but with an OPT record, is from a server that knows EDNS. It is asked
// once, and a client that sent no OPT record gets none. Over TCP such a reply does not count as one.
func TestAnErrorWithoutTheQuestionButWithAnOPTRecord(t *testing.T) {
	for _, rcode := range []dnsmessage.RCode{dnsmessage.RCodeRefused, dnsmessage.RCodeNotImplemented} {
		for _, tr := range []Transport{UDP, TCP} {
			server := newPlainServer(t, func(q dnsmessage.Message) dnsmessage.Message {
				return dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RCode: rcode}, Additionals: q.Additionals}
			})
			for _, edns := range []bool{false, true} {
				r := newRouter(t, Config{Servers: []Server{{Transport: tr, Addr: server.addr}}}, newClock(), Seams{})
				server.asked.Store(0)
				wire := r.Exchange(t.Context(), query(t, "www.example.", dnsmessage.TypeA, edns, false), nil)
				if n := server.asked.Load(); n != 1 {
					t.Errorf("%s, %v, a client with EDNS %t: the server was asked %d times, want once", tr, rcode, edns, n)
				}
				if tr == TCP {
					if wire != nil {
						t.Errorf("tcp, %v, a client with EDNS %t got %x, want no reply", rcode, edns, wire)
					}
					continue
				}
				var m dnsmessage.Message
				if err := m.Unpack(wire); err != nil || m.RCode != rcode || (len(m.Additionals) == 1) != edns {
					t.Errorf("udp, %v, a client with EDNS %t got %+v (%v), want the error, with an OPT record only for a client with one", rcode, edns, m, err)
				}
			}
		}
	}
}

// Scenario (#6551): a server that does not answer the query without the OPT record has failed: its error is not the answer, the next server's is.
func TestTheNextServerIsAskedWhenTheSecondQueryGetsNoAnswer(t *testing.T) {
	first := newPlainServer(t, func(q dnsmessage.Message) dnsmessage.Message {
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RCode: dnsmessage.RCodeFormatError}, Questions: q.Questions}
		if len(q.Additionals) == 0 {
			m.ID++ // not a reply to it
		}
		return m
	})
	second := newPlainServer(t, aRecord("192.0.2.1", 60))
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: first.addr}, {Transport: UDP, Addr: second.addr}}, Timeout: 200 * time.Millisecond}, newClock(), Seams{})
	if m := ask(t, r, query(t, "www.example.", dnsmessage.TypeA, false, false)); len(m.Answers) != 1 || first.asked.Load() != 2 {
		t.Errorf("%+v after %d queries to the first server, want the second server's answer after 2", m, first.asked.Load())
	}
}

// Scenario (#6551): a reply over TCP that is too short for a DNS header is no reply.
func TestAReplyOverTCPThatIsTooShortIsNoReply(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = readFrame(conn)
			_, _ = conn.Write([]byte{0, 1, 0})
			_ = conn.Close()
		}
	}()
	r := newRouter(t, Config{Servers: []Server{{Transport: TCP, Addr: netip.MustParseAddrPort(l.Addr().String())}}}, newClock(), Seams{})
	if got := r.Exchange(t.Context(), query(t, "www.example.", dnsmessage.TypeA, false, false), nil); got != nil {
		t.Errorf("got %x, want no reply", got)
	}
}

// Scenario (#6551): the check of the servers asks as the forwarder does, with the OPT record, so a server that does not answer such a query
// does not work there either.
func TestTheServerCheckAsksWithTheOPTRecord(t *testing.T) {
	var records atomic.Int32
	server := newPlainServer(t, func(q dnsmessage.Message) dnsmessage.Message {
		records.Store(int32(len(q.Additionals)))
		return aRecord("192.0.2.1", 60)(q)
	})
	got := CheckServers(t.Context(), []Server{{Transport: UDP, Addr: server.addr}}, nil, nil, 2*time.Second)
	if len(got) != 1 || len(got[0].Addresses) != 1 || !got[0].Addresses[0].Works || records.Load() != 1 {
		t.Errorf("%+v, asked with %d OPT records; want a server that works, asked with 1", got, records.Load())
	}
}
