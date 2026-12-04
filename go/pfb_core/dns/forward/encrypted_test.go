package forward

import (
	"context"
	"crypto/tls"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

// fakeTransports answers each transport of a server, or fails it, and counts what each was asked.
type fakeTransports struct {
	mu     sync.Mutex
	answer map[Transport]bool
	asked  map[Transport]int
	dialed []Transport
}

func newFakeTransports(answering ...Transport) *fakeTransports {
	f := &fakeTransports{answer: map[Transport]bool{}, asked: map[Transport]int{}}
	f.set(answering...)
	return f
}

// set makes exactly answering answer.
func (f *fakeTransports) set(answering ...Transport) {
	f.mu.Lock()
	defer f.mu.Unlock()
	clear(f.answer)
	for _, t := range answering {
		f.answer[t] = true
	}
}

func (f *fakeTransports) count(t Transport) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.asked[t]
}

type fakeClient struct {
	f *fakeTransports
	t Transport
}

func (c fakeClient) exchange(_ context.Context, wire []byte) ([]byte, error) {
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	c.f.asked[c.t]++
	if !c.f.answer[c.t] {
		return nil, errors.New(string(c.t) + " does not answer")
	}
	return reply(aRecord("192.0.2.40", 60), wire), nil
}

func (fakeClient) close() {}

// fakeRouter is a router whose servers are all f.
func fakeRouter(t *testing.T, f *fakeTransports, servers ...Server) *Router {
	t.Helper()
	r := newRouter(t, Config{Servers: servers}, newClock(), Seams{})
	r.dial = func(s Server, _ netip.Addr, _ time.Duration, _ *tls.Config) client {
		f.mu.Lock()
		f.dialed = append(f.dialed, s.Transport)
		f.mu.Unlock()
		return fakeClient{f, s.Transport}
	}
	return r
}

func answered(t *testing.T, r *Router) bool {
	t.Helper()
	_, ok := answers(t, r, "enc.example.")
	return ok
}

var encryptedOrder = []Transport{"doq", "doh3", "doh2", "dot"}

// Scenario (#4410): an Encrypted server is asked over DoQ, then DoH over HTTP/3, then over HTTP/2, then DoT; the first that answers
// is kept, and the next query goes straight to it without asking the earlier ones again.
func TestAnEncryptedServerSticksToTheFirstTransportThatAnswers(t *testing.T) {
	f := newFakeTransports("doh2", "dot")
	r := fakeRouter(t, f, Server{Transport: "encrypted", Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"})
	if !answered(t, r) {
		t.Fatal("the first query was not answered over DoH over HTTP/2")
	}
	want := map[Transport]int{"doq": 1, "doh3": 1, "doh2": 1, "dot": 0}
	for tr, n := range want {
		if f.count(tr) != n {
			t.Errorf("first query: %s asked %d times, want %d (DoQ, DoH3, then DoH2 answers)", tr, f.count(tr), n)
		}
	}
	if !answered(t, r) {
		t.Fatal("the second query was not answered")
	}
	if f.count("doh2") != 2 || f.count("doq") != 1 || f.count("doh3") != 1 {
		t.Errorf("second query: DoQ %d, DoH3 %d, DoH2 %d; want it asked over DoH2 alone, the transport the server answered on",
			f.count("doq"), f.count("doh3"), f.count("doh2"))
	}
}

// Scenario (#4410): the kept transport is left only when it fails: that query starts again from the top of the order, and the
// transport that then answers is kept.
func TestAnEncryptedServerLooksAgainFromTheTopWhenItsTransportFails(t *testing.T) {
	f := newFakeTransports("dot")
	r := fakeRouter(t, f, Server{Transport: "encrypted", Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"})
	if !answered(t, r) {
		t.Fatal("not answered over DoT")
	}
	f.set("doq")
	if !answered(t, r) {
		t.Fatal("once DoT failed, the query was not answered over DoQ from the top of the order")
	}
	if f.count("dot") != 2 || f.count("doq") != 2 {
		t.Errorf("DoT asked %d times, DoQ %d; want DoT once more (it failed), then DoQ from the top", f.count("dot"), f.count("doq"))
	}
	if !answered(t, r) {
		t.Fatal("not answered over the DoQ it now keeps")
	}
	if f.count("doq") != 3 || f.count("dot") != 2 {
		t.Errorf("DoQ asked %d times, DoT %d; want the next query on DoQ alone", f.count("doq"), f.count("dot"))
	}
}

// Scenario (#4410): Encrypted never asks in plain DNS, even when no encrypted transport answers; a DoH server named by its URL is
// asked over HTTP/3, then HTTP/2, and over nothing else.
func TestEncryptedNeverAsksInPlainDNSAndDoHKeepsToItsTwoVersions(t *testing.T) {
	f := newFakeTransports()
	r := fakeRouter(t, f, Server{Transport: "encrypted", Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"})
	if answered(t, r) {
		t.Fatal("answered although no encrypted transport answers")
	}
	for _, tr := range f.dialed {
		if !slices.Contains(encryptedOrder, tr) {
			t.Errorf("an Encrypted server was asked over %q; want only %v", tr, encryptedOrder)
		}
	}
	for _, tr := range encryptedOrder {
		if f.count(tr) != 1 {
			t.Errorf("%s asked %d times, want once: every encrypted transport is tried before the server fails", tr, f.count(tr))
		}
	}

	g := newFakeTransports("doh2")
	d := fakeRouter(t, g, Server{Transport: DoH, Addr: netip.MustParseAddrPort("192.0.2.2:0"), Host: "dns.test", Path: "/q"})
	if !answered(t, d) {
		t.Fatal("a DoH server was not answered over HTTP/2 once HTTP/3 failed")
	}
	if g.count("doh3") != 1 || g.count("doh2") != 1 || len(g.dialed) != 2 {
		t.Errorf("a DoH server was asked over %v (DoH3 %d, DoH2 %d); want DoH3, then DoH2, and nothing else", g.dialed, g.count("doh3"),
			g.count("doh2"))
	}
}
