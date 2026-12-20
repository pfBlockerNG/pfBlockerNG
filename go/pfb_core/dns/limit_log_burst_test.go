package dns

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// A burst that starts inside the floor of the last line is not logged at once, but it is not hidden either: while it
// goes on, its next refusal once the floor has passed is logged. A limit's line stays at most one per limitLogInterval.
//
// Each scenario: burst A is logged at t0 and drains; burst B starts 10 s later and is held; a refusal of B 40 s after t0
// brings the lines to 2.

const burstGap = 10 * time.Second

func TestAnAddressBurstInsideTheFloorIsLoggedOnceTheFloorHasPassed(t *testing.T) {
	logs := &capturedLog{}
	g := newGateway(nil, nil, nil, time.Second, logs.logf)
	clock := newStepClock()
	g.now = clock.read
	a := netip.MustParseAddr("192.0.2.7")
	lines := func() int { return strings.Count(logs.joined(), "client address limit") }
	refuse := func(what string) {
		t.Helper()
		if g.udpAddrs.take(a, 1, "UDP queries", g.logf) {
			t.Fatalf("%s: a second slot over a share of 1 was granted", what)
		}
	}
	if !g.udpAddrs.take(a, 1, "UDP queries", g.logf) {
		t.Fatal("burst A: the address's first slot was refused")
	}
	refuse("burst A")
	g.udpAddrs.release(a)
	clock.advance(burstGap)
	if !g.udpAddrs.take(a, 1, "UDP queries", g.logf) {
		t.Fatal("burst B: the address's first slot was refused")
	}
	refuse("burst B")
	if n := lines(); n != 1 {
		t.Fatalf("burst B 10 s after A's line brought the lines to %d, want 1: the floor holds it back", n)
	}
	clock.advance(limitLogInterval - burstGap)
	refuse("burst B, later")
	if n := lines(); n != 2 {
		t.Fatalf("burst B still refusing once the floor has passed brought the lines to %d, want 2", n)
	}
	g.udpAddrs.release(a)
}

func TestAConnectionBurstInsideTheFloorIsLoggedOnceTheFloorHasPassed(t *testing.T) {
	logs := &capturedLog{}
	g := newGateway(nil, nil, nil, time.Second, logs.logf)
	clock := newStepClock()
	g.now = clock.read
	lines := func() int { return strings.Count(logs.joined(), "DoH and DoQ client limit") }
	fill := func(what string) {
		t.Helper()
		for i := range maxMuxConns {
			if !g.muxConns.take(g.logf) {
				t.Fatalf("%s: connection %d of %d was refused", what, i+1, maxMuxConns)
			}
		}
	}
	refuse := func(what string) {
		t.Helper()
		if g.muxConns.take(g.logf) {
			t.Fatalf("%s: a connection over the limit was granted", what)
		}
	}
	drain := func() {
		for range maxMuxConns {
			g.muxConns.release()
		}
	}
	fill("burst A")
	refuse("burst A")
	drain()
	clock.advance(burstGap)
	fill("burst B")
	refuse("burst B")
	if n := lines(); n != 1 {
		t.Fatalf("burst B 10 s after A's line brought the lines to %d, want 1: the floor holds it back", n)
	}
	clock.advance(limitLogInterval - burstGap)
	refuse("burst B, later")
	if n := lines(); n != 2 {
		t.Fatalf("burst B still refusing once the floor has passed brought the lines to %d, want 2", n)
	}
	drain()
}

func TestATCPBurstInsideTheFloorIsLoggedOnceTheFloorHasPassed(t *testing.T) {
	clock := newStepClock()
	r := newRig(t, rigConfig{acl: aclMixed, perAddr: noAddrCap, beforeServe: func(g *gateway) { g.now = clock.read }})
	r.autoAnswer(echoAnswer)
	lines := func() int { return strings.Count(r.logs.joined(), "TCP client limit") }
	fill := func() []net.Conn {
		conns := make([]net.Conn, maxTCPConns)
		for i := range conns {
			conns[i] = r.tcpClient("")
		}
		return conns
	}
	closeAll := func(conns []net.Conn) {
		for _, c := range conns {
			_ = c.Close()
		}
		eventually(t, "every connection to drain", func() bool { return r.g.tcpConns.Load() == 0 })
	}
	burstA := fill()
	requireTCPClosed(t, r.tcpClient("")) // accepted in order: once this one is shut, the first 128 hold their slots
	closeAll(burstA)
	clock.advance(burstGap)
	burstB := fill()
	requireTCPClosed(t, r.tcpClient(""))
	if n := lines(); n != 1 {
		t.Fatalf("burst B 10 s after A's line brought the lines to %d, want 1: the floor holds it back: %s", n, r.logs.joined())
	}
	clock.advance(limitLogInterval - burstGap)
	requireTCPClosed(t, r.tcpClient(""))
	if n := lines(); n != 2 {
		t.Fatalf("burst B still refusing once the floor has passed brought the lines to %d, want 2: %s", n, r.logs.joined())
	}
	closeAll(burstB)
}

func TestADoHAndDoQQueryBurstInsideTheFloorIsLoggedOnceTheFloorHasPassed(t *testing.T) {
	clock := newStepClock()
	ended, end := context.WithCancel(context.Background()) // a query over the full budget waits: one whose context has ended is refused at once
	end()
	r := newRig(t, rigConfig{acl: aclMixed, perAddr: noAddrCap, beforeServe: func(g *gateway) { g.now = clock.read }})
	gates := map[byte]chan struct{}{'a': make(chan struct{}), 'b': make(chan struct{})} // first letter of a burst's names
	r.autoAnswer(func(q decidedQuery) []byte {
		if gate, ok := gates[q.wire[13]]; ok { // wire[12] is the first label's length
			<-gate
		}
		return echoAnswer(q)
	})
	client := netip.MustParseAddr(clientAllowed)
	lines := func() int { return strings.Count(r.logs.joined(), "DoH and DoQ queries in flight") }
	var wg sync.WaitGroup
	hold := func(tag string) {
		t.Helper()
		for i := range maxMuxInflight {
			wire := buildQuery(t, uint16(i+1), fmt.Sprintf("%s%d.example.", tag, i), true)
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, ok := r.g.resolveShared(r.g.ctx, client, netip.Addr{}, clientDoH, wire, noForward(t)); !ok {
					t.Errorf("burst %s, query %d: refused, want it admitted", tag, i)
				}
			}()
		}
		for range maxMuxInflight {
			r.nextQuery() // every query has reached the decider: the cap is full
		}
	}
	refuse := func(what string) {
		t.Helper()
		if reply, ok := r.g.resolveShared(ended, client, netip.Addr{}, clientDoH, buildQuery(t, 1, "over.example.", true), noForward(t)); ok || reply != nil {
			t.Fatalf("%s: a query over the cap got ok=%v, want it refused", what, ok)
		}
	}
	hold("a")
	refuse("burst A")
	close(gates['a'])
	wg.Wait()
	clock.advance(burstGap)
	hold("b")
	refuse("burst B")
	if n := lines(); n != 1 {
		t.Fatalf("burst B 10 s after A's line brought the lines to %d, want 1: the floor holds it back: %s", n, r.logs.joined())
	}
	clock.advance(limitLogInterval - burstGap)
	refuse("burst B, later")
	if n := lines(); n != 2 {
		t.Fatalf("burst B still refusing once the floor has passed brought the lines to %d, want 2: %s", n, r.logs.joined())
	}
	close(gates['b'])
	wg.Wait()
}
