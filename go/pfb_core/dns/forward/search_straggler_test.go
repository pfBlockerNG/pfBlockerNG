package forward

import (
	"context"
	"crypto/tls"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// gateClient answers like fakeClient, after gate saw which call of its transport this is.
type gateClient struct {
	f    *fakeTransports
	t    Transport
	gate func(call int)
}

func (c gateClient) exchange(_ context.Context, wire []byte) ([]byte, error) {
	c.f.mu.Lock()
	c.f.asked[c.t]++
	call, ok := c.f.asked[c.t], c.f.answer[c.t]
	c.f.mu.Unlock()
	c.gate(call)
	if !ok {
		return nil, errors.New(string(c.t) + " does not answer")
	}
	return reply(aRecord("192.0.2.41", 60), wire), nil
}

func (gateClient) close() {}

// Scenario (#4410): a query still searching when another one found the transport the server answers on does not undo that: its
// late failure over a transport the server does not keep leaves the kept one in place for the queries that follow.
func TestALateFailureOfAnotherTransportDoesNotDropTheKeptOne(t *testing.T) {
	f := newFakeTransports(DoH2)
	r := newRouter(t, Config{Servers: []Server{{Transport: Auto, Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"}}},
		newClock(), Seams{})
	inDoQ, failDoQ := make(chan struct{}), make(chan struct{})
	inDoH3, failDoH3 := make(chan struct{}), make(chan struct{})
	r.dial = func(s Server, _ netip.Addr, _ time.Duration, _ *tls.Config) client {
		return gateClient{f, s.Transport, func(call int) {
			switch {
			case s.Transport == DoQ && call == 1:
				close(inDoQ)
				<-failDoQ
			case s.Transport == DoH3 && call == 2:
				close(inDoH3)
				<-failDoH3
			}
		}}
	}
	var doQ, doH3 sync.Once
	releaseDoQ, releaseDoH3 := func() { doQ.Do(func() { close(failDoQ) }) }, func() { doH3.Do(func() { close(failDoH3) }) }
	straggler, finished := make(chan bool, 1), make(chan struct{})
	go func() { defer close(finished); straggler <- answered(t, r) }()
	t.Cleanup(func() { // the straggler is reaped on every exit, a failed one included
		releaseDoQ()
		releaseDoH3()
		select {
		case <-finished:
		case <-time.After(watchdog):
			t.Error("STUCK/ENVIRONMENT: the straggler did not end once released")
		}
	})
	reach := func(what string, barrier chan struct{}) { // a straggler that ends before the barrier fails the test at once
		t.Helper()
		select {
		case <-barrier:
		case <-finished:
			t.Fatalf("the straggler ended before %s", what)
		case <-time.After(watchdog):
			t.Fatalf("STUCK/ENVIRONMENT: never saw %s", what)
		}
	}
	reach("asking DoQ", inDoQ)
	if !answered(t, r) {
		t.Fatal("a query was not answered over DoH2 while another one was still on DoQ")
	}
	releaseDoQ()
	reach("asking DoH3", inDoH3)
	if !answered(t, r) {
		t.Fatal("the query after the straggler's DoQ failed was not answered")
	}
	if f.count(DoH3) != 2 {
		t.Errorf("DoH3 asked %d times, want twice (the first query's and the straggler's): the next query asks the kept DoH2 alone",
			f.count(DoH3))
	}
	releaseDoH3()
	if !recv(t, "the straggler's answer", straggler) {
		t.Error("the straggler was not answered over DoH2")
	}
}

// lateDoQ answers its first DoQ query only once released, and no other.
type lateDoQ struct {
	f           *fakeTransports
	in, release chan struct{}
}

func (c lateDoQ) exchange(_ context.Context, wire []byte) ([]byte, error) {
	c.f.mu.Lock()
	c.f.asked[DoQ]++
	call := c.f.asked[DoQ]
	c.f.mu.Unlock()
	if call != 1 {
		return nil, errors.New("doq does not answer")
	}
	close(c.in)
	<-c.release
	return reply(aRecord("192.0.2.41", 60), wire), nil
}

func (lateDoQ) close() {}

// Scenario (#4410): a query still on DoQ when another one kept DoH2 does not move the server off DoH2 when its DoQ answers late:
// the server keeps the first transport that answered until that one fails.
func TestALateAnswerOverAnotherTransportDoesNotReplaceTheKeptOne(t *testing.T) {
	f := newFakeTransports(DoH2)
	r := newRouter(t, Config{Servers: []Server{{Transport: Auto, Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"}}},
		newClock(), Seams{})
	doq := lateDoQ{f, make(chan struct{}), make(chan struct{})}
	r.dial = func(s Server, _ netip.Addr, _ time.Duration, _ *tls.Config) client {
		if s.Transport == DoQ {
			return doq
		}
		return fakeClient{f, s.Transport}
	}
	straggler := make(chan bool, 1)
	go func() { straggler <- answered(t, r) }()
	recv(t, "the straggler asking DoQ", doq.in)
	if !answered(t, r) {
		t.Fatal("a query was not answered over DoH2 while another one was still on DoQ")
	}
	close(doq.release)
	if !recv(t, "the straggler's answer", straggler) {
		t.Fatal("the straggler was not answered over DoQ")
	}
	asked := f.count(DoQ)
	if !answered(t, r) {
		t.Fatal("the query after the straggler was not answered")
	}
	if got := f.count(DoQ); got != asked {
		t.Errorf("DoQ asked again (%d times, was %d): the straggler's late DoQ answer replaced the kept DoH2", got, asked)
	}
}
