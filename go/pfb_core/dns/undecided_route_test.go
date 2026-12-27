package dns

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
)

// Scenario: the shape of a query does not get a client the address of a name that DNSBL blocks.
//
// Given Standalone, with the real decider, and a server that knows the address of every name,
// when a client asks for a listed name, or for an alias of one, with the TC bit set,
// then it gets FORMERR and no pinhole opens, whether the cache holds the reply or not.
func TestAQueryTheDeciderDoesNotReadGetsNoAddressInStandalone(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	r := newTraceRig(t, func(r *traceRig) {
		r.config.Forward = forward.Config{CacheMax: time.Hour, CacheSize: 10,
			Servers: []forward.Server{{Transport: forward.UDP, Addr: server.LocalAddr().(*net.UDPAddr).AddrPort()}}}
	})
	go func() {
		buf := make([]byte, maxWire)
		for {
			n, from, err := server.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = server.WriteToUDPAddrPort(r.unbound(buf[:n])[0], from)
		}
	}()
	g, opened := r.g.srv.g, 0
	g.pinholes = func(_ netip.Addr, reply []byte) <-chan struct{} {
		var m dnsmessage.Message
		if m.Unpack(reply) == nil && len(m.Answers) != 0 {
			opened++
		}
		return nil
	}
	ask := func(name string, tc bool) dnsmessage.Message {
		t.Helper()
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true, Truncated: tc},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		wire, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		var m dnsmessage.Message
		if err := m.Unpack(g.resolve(t.Context(), netip.MustParseAddr(tracedOther), netip.Addr{}, clientTCP, wire, g.via(nil))); err != nil {
			t.Fatal(err)
		}
		return m
	}
	leaked := func(m dnsmessage.Message) bool {
		for _, rr := range m.Answers {
			if a, ok := rr.Body.(*dnsmessage.AResource); ok && a.A != [4]byte{} {
				return true
			}
		}
		return false
	}

	if m := ask("free.example", false); !leaked(m) || opened != 1 {
		t.Fatalf("a name that is not listed got %+v and opened %d pinholes, so this test shows nothing", m.Answers, opened)
	}
	if m := ask("ads.example", false); leaked(m) {
		t.Fatalf("a listed name got %+v, so this test shows nothing", m.Answers)
	}
	if m := ask("shop.example", false); leaked(m) || r.g.srv.g.router.Load().CacheStats().Entries != 2 {
		t.Fatalf("an alias of a listed name got %+v, or its reply is not in the cache, so this test shows nothing", m.Answers)
	}
	opened = 0
	for _, name := range []string{"ads.example", "shop.example"} {
		if m := ask(name, true); m.RCode != dnsmessage.RCodeFormatError || len(m.Answers) != 0 || opened != 0 {
			t.Errorf("%s with TC: %v, answers %+v, %d pinholes, want FORMERR, none and none", name, m.RCode, m.Answers, opened)
		}
	}
}
