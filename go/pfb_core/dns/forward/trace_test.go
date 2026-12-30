package forward

import (
	"context"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/maypok86/otter/v2"
	"github.com/maypok86/otter/v2/stats"
	"golang.org/x/net/dns/dnsmessage"
)

// traced is one exchange of a trace of r: the first answer's address, "" without one, and where it came from.
func traced(t *testing.T, r *Router, name string, unbound []byte) (string, Hop) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), watchdog)
	defer cancel()
	tr := r.Tracer()
	defer tr.Close()
	out, hop := tr.Exchange(ctx, query(t, name, dnsmessage.TypeA, false, false), func(context.Context, []byte) []byte { return unbound })
	var m dnsmessage.Message
	if out == nil || m.Unpack(out) != nil || len(m.Answers) == 0 {
		return "", hop
	}
	return netip.AddrFrom4(m.Answers[0].Body.(*dnsmessage.AResource).A).String(), hop
}

// Scenario (#4299): a trace goes where a client's query goes, names the route and each server it asked, and leaves the router as it was:
// its reply cache, the servers' health and transports, and the fallback.
func TestATraceAsksAsTheRouterDoesAndLeavesNoMark(t *testing.T) {
	dead := newPlainServer(t, rcodeOnly(dnsmessage.RCodeServerFailure, false, 0, 0))
	up, corp := newPlainServer(t, aRecord("192.0.2.1", 300)), newPlainServer(t, aRecord("192.0.2.2", 300))
	at := func(s *plainServer) Server { return Server{Transport: UDP, Addr: s.addr} }
	clock := newClock()
	r := newRouter(t, Config{Servers: []Server{at(dead), at(up)}, Domains: []DomainRoute{{"corp.example", []Server{at(corp)}}},
		CacheMax: time.Hour, CacheSize: 10}, clock, Seams{})
	before := r.State()

	got, hop := traced(t, r, "a.example.", nil)
	want := Hop{Route: "default", Servers: []Asked{{Server: at(dead).String(), Transport: UDP, Rcode: "SERVFAIL"}, {Server: at(up).String(), Transport: UDP, Rcode: "NOERROR"}}}
	if got != "192.0.2.1" || !reflect.DeepEqual(hop, want) {
		t.Errorf("a.example: %s by %+v, want 192.0.2.1 by %+v", got, hop, want)
	}
	if got, hop := traced(t, r, "a.corp.example.", nil); got != "192.0.2.2" || hop.Route != "domain:corp.example" {
		t.Errorf("a.corp.example: %s by %+v", got, hop)
	}
	if n := r.CacheStats().Entries; n != 0 {
		t.Errorf("the traces left %d replies in the cache", n)
	}
	if after := r.State(); !reflect.DeepEqual(after, before) {
		t.Errorf("the traces changed the servers' state: %+v, before %+v", after, before)
	}

	ask(t, r, query(t, "a.example.", dnsmessage.TypeA, false, false)) // a client's
	asked := up.asked.Load()
	if got, hop := traced(t, r, "a.example.", nil); got != "192.0.2.1" || !reflect.DeepEqual(hop, Hop{Route: "default", Cached: true}) || up.asked.Load() != asked {
		t.Errorf("a cached name: %s by %+v, %d queries sent", got, hop, up.asked.Load()-asked)
	}
}

// Scenario (#4299, #6532): Unbound does not answer. The trace says so, asks no fallback server, starts no fallback and tells nobody, however
// often it is asked; and once the router fell back, the trace names the fallback server and does not ask Unbound.
func TestATraceNamesTheFallbackAndStartsNone(t *testing.T) {
	up := newPlainServer(t, aRecord("192.0.2.3", 300))
	server := Server{Transport: UDP, Addr: up.addr}
	told := make(chan string, 10)
	r := NewWith(Config{Unbound: true, Fallback: []Server{server}, Timeout: time.Second}, func(context.Context, []byte) []byte { return nil },
		func(text string) { told <- text }, t.Logf, Seams{ProbeEvery: time.Hour})
	defer r.Close()
	fallback := Asked{Server: server.String(), Transport: UDP, Rcode: "NOERROR"}
	for range unboundDownAfter + 1 {
		got, hop := traced(t, r, "a.example.", nil)
		want := Hop{Route: "unbound", Servers: []Asked{{Server: "unbound", Error: "no answer"}}}
		if got != "" || !reflect.DeepEqual(hop, want) {
			t.Fatalf("%q by %+v, want no answer by %+v", got, hop, want)
		}
	}
	if len(told) != 0 || r.State().FallbackActive || r.unboundMisses.Load() != 0 {
		t.Fatalf("the traces told %d notices, left %d misses, and the fallback is active: %t", len(told), r.unboundMisses.Load(), r.State().FallbackActive)
	}
	answer := reply(aRecord("192.0.2.4", 300), query(t, "a.example.", dnsmessage.TypeA, false, false))
	if got, hop := traced(t, r, "a.example.", answer); got != "192.0.2.4" || !reflect.DeepEqual(hop, Hop{Route: "unbound", Servers: []Asked{{Server: "unbound", Rcode: "NOERROR"}}}) {
		t.Errorf("Unbound answers: %s by %+v", got, hop)
	}
	for range unboundDownAfter { // clients' queries make the router fall back
		r.Exchange(t.Context(), query(t, "a.example.", dnsmessage.TypeA, false, false), func(context.Context, []byte) []byte { return nil })
	}
	if !r.State().FallbackActive {
		t.Fatal("the router did not fall back")
	}
	if got, hop := traced(t, r, "a.example.", answer); got != "192.0.2.3" || !reflect.DeepEqual(hop, Hop{Route: "fallback", Servers: []Asked{fallback}}) {
		t.Errorf("fallen back: %s by %+v", got, hop)
	}
}

// Scenario (#4299): a server that rests is asked after the others, as for a client, and one that does not answer is named with why.
func TestATraceKnowsWhichServerRests(t *testing.T) {
	up := newPlainServer(t, aRecord("192.0.2.1", 0))
	clock := newClock()
	gone := Server{Transport: TCP, Addr: netip.MustParseAddrPort("127.0.0.1:1")}
	good := Server{Transport: UDP, Addr: up.addr}
	r := newRouter(t, Config{Servers: []Server{gone, good}}, clock, Seams{})
	if _, hop := traced(t, r, "a.example.", nil); len(hop.Servers) != 2 || hop.Servers[0].Error == "" || hop.Servers[0].Rcode != "" {
		t.Errorf("a server that is gone: %+v", hop)
	}
	for range 2 {
		ask(t, r, query(t, "a.example.", dnsmessage.TypeA, false, false))
	}
	if _, hop := traced(t, r, "a.example.", nil); len(hop.Servers) != 1 || hop.Servers[0].Server != good.String() {
		t.Errorf("while it rests: %+v", hop)
	}
}

// Scenario (#4299): a trace that is answered from the reply cache does not count as a read of it, and makes no cache of its own.
func TestATraceReadsTheReplyCacheQuietly(t *testing.T) {
	up := newPlainServer(t, aRecord("192.0.2.1", 300))
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: up.addr}}, CacheMax: time.Hour, CacheSize: 10}, newClock(), Seams{})
	read := stats.NewCounter()
	r.cache.c = otter.Must(&otter.Options[cacheKey, cached]{MaximumSize: 10, StatsRecorder: read,
		ExpiryCalculator: otter.ExpiryWritingFunc(func(e otter.Entry[cacheKey, cached]) time.Duration { return e.Value.lifetime })})
	ask(t, r, query(t, "a.example.", dnsmessage.TypeA, false, false))
	before := read.Snapshot()
	if _, hop := traced(t, r, "a.example.", nil); !hop.Cached || read.Snapshot() != before {
		t.Errorf("%+v: the reads were %+v, and are %+v", hop, before, read.Snapshot())
	}
	ask(t, r, query(t, "a.example.", dnsmessage.TypeA, false, false))
	if read.Snapshot() == before {
		t.Error("a query's read is not counted either, so this test shows nothing")
	}
}

// Scenario (#4299): a trace knows of every server what the router knows: a transport that it settled on is not searched again.
func TestATraceStartsFromWhatTheRouterKnows(t *testing.T) {
	server := func(i int) Server {
		return Server{Transport: Auto, Host: "dns.example", Addr: netip.AddrPortFrom(netip.Addr{}, uint16(850+i))}
	}
	r := newRouter(t, Config{Unbound: true, Servers: []Server{server(1)}, Fallback: []Server{server(2), server(3)}, Domains: []DomainRoute{{"corp.example", []Server{server(4)}}}}, newClock(), Seams{})
	i := 0
	all := func(r *Router) (out []*upstream) {
		for _, rt := range r.routes() {
			out = append(out, rt.upstreams...)
		}
		return out
	}
	for _, u := range all(r) {
		i++
		u.kept, u.next, u.failures, u.downUntil = DoT, i, i, r.now().Add(time.Duration(i)*time.Minute)
		u.addrs, u.addrsUntil = []netip.Addr{netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})}, r.now().Add(time.Hour)
	}
	tr := r.Tracer()
	defer tr.Close()
	for i, u := range all(tr.r) {
		want := all(r)[i]
		if got := u; got.kept != want.kept || got.next != want.next || got.failures != want.failures || got.downUntil != want.downUntil ||
			!reflect.DeepEqual(got.addrs, want.addrs) || got.addrsUntil != want.addrsUntil {
			t.Errorf("of server %d the trace knows %+v", i, u.state())
		}
	}
}
