package forward

import (
	"bytes"
	"context"
	"crypto/tls"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
)

// echoServer is an upstream that answers every query with one A record and the query's own EDNS options, as a server that supports
// cookies does. It is not safe for queries at the same time.
type echoServer struct {
	seen  [][]byte
	addrs []byte // the last octet of the address in the reply to each query, in order; then the last again
	held  func() // called before a reply goes out; nil: nothing
}

func (s *echoServer) close() {}

func (s *echoServer) exchange(_ context.Context, wire []byte) ([]byte, error) {
	last := s.addrs[min(len(s.seen), len(s.addrs)-1)]
	s.seen = append(s.seen, bytes.Clone(wire))
	m, err := dnswire.Parse(wire)
	if err != nil {
		return nil, err
	}
	m.Flags |= dnswire.QR
	m.Answers = []dnswire.RR{{Name: m.Questions[0].Name, Rtype: 1, Rclass: 1, TTL: 300, Rdata: []byte{192, 0, 2, last}}}
	if s.held != nil {
		s.held()
	}
	return dnswire.Encode(m)
}

func (s *echoServer) router(t *testing.T) *Router {
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: netip.MustParseAddrPort("192.0.2.53:53")}}, CacheSize: 10,
		CacheMax: time.Hour}, newClock(), Seams{})
	r.dial = func(Server, netip.Addr, time.Duration, *tls.Config) client { return s }
	return r
}

// Scenario (#6223): what one client puts in its EDNS options reaches neither the server nor another client.
//
// Given a server that sends the options of a query back, and a reply cache, when two clients ask the same question, each with a
// cookie of its own (RFC 7873) and one with its subnet (RFC 7871), then the server is asked once, with the first client's query
// but for its options, and neither reply has an option. The same goes for a name with a dot inside a label, as a printer's service
// name has, but that its reply is not cached.
func TestAClientsEDNSOptionsStayBetweenItAndPfBDNS(t *testing.T) {
	first := []byte{0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2, 0, 3, 0, 0}
	second := []byte{0, 10, 0, 8, 8, 7, 6, 5, 4, 3, 2, 1}
	for name, asked := range map[string]int{"\x03www\x07example\x00": 1, "\x07LJ 4.5x\x04_ipp\x07example\x00": 2} {
		s := &echoServer{addrs: []byte{7}}
		r := s.router(t)
		query := func(options []byte) []byte {
			wire := append([]byte{0x42, 0x98, 1, 0x10, 0, 1, 0, 0, 0, 0, 0, 1}, name+"\x00\x01\x00\x01"...)
			return append(append(wire, 0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, byte(len(options))), options...)
		}
		for i, options := range [][]byte{first, second} {
			reply := r.Exchange(t.Context(), query(options), nil)
			m, err := dnswire.Parse(reply)
			if err != nil || len(m.Answers) != 1 || len(m.Additional) != 1 {
				t.Fatalf("%q, client %d: reply %x (%v); want one answer and one OPT", name, i+1, reply, err)
			}
			if got := m.Additional[0].Rdata; len(got) != 0 {
				t.Errorf("%q, client %d got the EDNS options %x; want none", name, i+1, got)
			}
		}
		if len(s.seen) != asked {
			t.Errorf("%q: the server was asked %d times, want %d", name, len(s.seen), asked)
		}
		for _, sent := range s.seen {
			if !bytes.Equal(sent, query(nil)) {
				t.Errorf("%q: the server was sent\n%x, want\n%x", name, sent, query(nil))
			}
		}
	}
}

// Scenario (#6224): a reply that was asked for before Clear cache is not served after it.
//
// Given a query whose reply is on its way, when the cache is cleared, the reply comes in, and the name is asked again, then the
// server is asked again, and its new reply is the one that is cached, for clients and for a trace.
func TestAReplyOnItsWayAtClearCacheIsNotServedAfterIt(t *testing.T) {
	s := &echoServer{addrs: []byte{7, 8}}
	r := s.router(t)
	s.held = func() { s.held = nil; r.ClearCache() }
	wire := query(t, "changed.example.", dnsmessage.TypeA, false, false)
	for i, want := range []byte{7, 8, 8} {
		m := ask(t, r, wire)
		if len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{192, 0, 2, want} {
			t.Errorf("lookup %d got %+v, want 192.0.2.%d", i+1, m.Answers, want)
		}
	}
	if len(s.seen) != 2 {
		t.Errorf("the server was asked %d times, want 2", len(s.seen))
	}
	tr := r.Tracer()
	defer tr.Close()
	if reply, hop := tr.Exchange(t.Context(), wire, nil); !hop.Cached || !bytes.HasSuffix(reply, []byte{192, 0, 2, 8}) {
		t.Errorf("a trace after Clear cache got %x from %+v, want the cached reply with 192.0.2.8", reply, hop)
	}
}
