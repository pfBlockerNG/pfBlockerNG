package forward

import (
	"context"
	"crypto/tls"
	"errors"
	"net/netip"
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
	r := newRouter(t, Config{Servers: []Server{{Transport: Encrypted, Addr: netip.MustParseAddrPort("192.0.2.1:0"), Host: "dns.test"}}},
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
	straggler := make(chan bool)
	go func() { straggler <- answered(t, r) }()
	<-inDoQ
	if !answered(t, r) {
		t.Fatal("a query was not answered over DoH2 while another one was still on DoQ")
	}
	close(failDoQ)
	<-inDoH3
	if !answered(t, r) {
		t.Fatal("the query after the straggler's DoQ failed was not answered")
	}
	if f.count(DoH3) != 2 {
		t.Errorf("DoH3 asked %d times, want twice (the first query's and the straggler's): the next query asks the kept DoH2 alone",
			f.count(DoH3))
	}
	close(failDoH3)
	if !<-straggler {
		t.Error("the straggler was not answered over DoH2")
	}
}
