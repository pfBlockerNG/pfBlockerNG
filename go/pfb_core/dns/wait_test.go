package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// Issue #5174: a DoH or DoQ query over the budget of 512 they share waits for a slot instead of being refused, and one
// address may use the whole budget: queries have no share per address.
func TestADoHOrDoQQueryOverTheSharedBudgetWaitsForASlot(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed})
	var held sync.WaitGroup
	t.Cleanup(held.Wait)                                                       // runs after the gate below opens: no held query reports after the test ends
	tokens, failed := make(chan struct{}, maxMuxInflight), make(chan struct{}) // each token lets one held query finish
	t.Cleanup(func() { close(failed) })                                        // a test that stops early frees every held query
	r.autoAnswer(func(q decidedQuery) []byte {
		if bytes.Contains(q.wire, []byte("held")) {
			select {
			case <-tokens:
			case <-failed:
			}
		}
		return echoAnswer(q)
	})
	client := netip.MustParseAddr(clientAllowed)
	for i := range maxMuxInflight {
		wire := buildQuery(t, uint16(i+1), fmt.Sprintf("held%d.example.", i), true)
		held.Go(func() {
			if reply, ok := r.g.resolveShared(r.g.ctx, client, netip.Addr{}, clientDoH, wire, noForward(t)); !ok || !bytes.Equal(reply, echoAnswer(decidedQuery{wire: wire})) {
				t.Errorf("held query %d: ok=%v reply=%x, want it admitted and answered", i, ok, reply)
			}
		})
	}
	for range maxMuxInflight {
		r.nextQuery() // one address has the whole budget in flight
	}
	over := buildQuery(t, 1, "over.example.", true)
	answered := make(chan bool, 1)
	go func() {
		reply, ok := r.g.resolveShared(r.g.ctx, client, netip.Addr{}, clientDoQ, over, noForward(t))
		answered <- ok && bytes.Equal(reply, echoAnswer(decidedQuery{wire: over}))
	}()
	eventually(t, "the query over the budget to be waiting", func() bool {
		return strings.Contains(r.logs.joined(), "DoH and DoQ queries in flight")
	})
	r.requireNoOtherQuery()

	tokens <- struct{}{} // one held query finishes: the waiting one takes its slot
	if q := r.nextQuery(); !bytes.Equal(q.wire, over) {
		t.Fatalf("the decider's next query is %x, want the one that waited", q.wire)
	}
	select {
	case ok := <-answered:
		if !ok {
			t.Fatal("the query that waited was refused or answered wrongly")
		}
	case <-time.After(watchdog):
		t.Fatal("STUCK/ENVIRONMENT: the query that waited was never answered")
	}
	for range maxMuxInflight - 1 {
		tokens <- struct{}{}
	}
	held.Wait()
}

// A query waits for a slot only as long as its context lives (resolveShared bounds it by 2 x timeout + grace, which
// TestAQueryThatWaitedPastItsLimitGetsItsTransportsOverloadAnswer exercises on the transports); once the context ends
// the query is refused, and the decider never sees it.
func TestADoHOrDoQQueryWhoseContextEndsWhileItWaitsIsRefused(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed})
	hold := make(chan struct{})
	release := sync.OnceFunc(func() { close(hold) })
	var held, asking sync.WaitGroup
	t.Cleanup(func() { release(); asking.Wait(); held.Wait() }) // a test that stops early still sees every query out
	r.autoAnswer(func(q decidedQuery) []byte { <-hold; return echoAnswer(q) })
	client := netip.MustParseAddr(clientAllowed)
	for i := range maxMuxInflight {
		wire := buildQuery(t, uint16(i+1), fmt.Sprintf("held%d.example.", i), true)
		held.Go(func() { r.g.resolveShared(r.g.ctx, client, netip.Addr{}, clientDoH, wire, noForward(t)) })
	}
	for range maxMuxInflight {
		r.nextQuery()
	}
	over, fwd := buildQuery(t, 1, "over.example.", true), noForward(t)
	ctx, end := context.WithCancel(r.g.ctx)
	defer end()
	refused := make(chan bool, 1)
	asking.Go(func() {
		reply, ok := r.g.resolveShared(ctx, client, netip.Addr{}, clientDoH, over, fwd)
		refused <- !ok && reply == nil
	})
	eventually(t, "the query over the budget to be waiting", func() bool {
		return strings.Contains(r.logs.joined(), "DoH and DoQ queries in flight")
	})
	end()
	select {
	case ok := <-refused:
		if !ok {
			t.Fatal("a query whose context ended while it waited was admitted, want it refused")
		}
	case <-time.After(watchdog):
		t.Fatal("STUCK/ENVIRONMENT: a query whose context ended kept waiting")
	}
	r.requireNoOtherQuery()
}

// The same on the real transports: 8 DoH and 8 DoQ connections hold 32 queries each, the whole budget; one more query
// on each transport waits and is answered (200, and the echo on the stream) once held queries finish.
func TestDoHAndDoQQueriesOverTheBudgetAreAnsweredOnceASlotFrees(t *testing.T) {
	const conns, perConn = 8, 32
	r := newRig(t, rigConfig{acl: aclMixed})
	m := newTLSMaterial(t)
	dohAddr, doqAddr := r.serveDoH(m), r.serveDoQ(m)
	tokens, failed := make(chan struct{}, maxMuxInflight), make(chan struct{})
	t.Cleanup(func() { close(failed) })
	r.autoAnswer(func(q decidedQuery) []byte {
		if bytes.Contains(q.wire, []byte("held")) {
			select {
			case <-tokens:
			case <-failed:
			}
		}
		return echoAnswer(q)
	})
	var wg sync.WaitGroup
	failures := make(chan string, 2*conns*perConn+2)
	ask := func(what string, do func() error) {
		wg.Go(func() {
			if err := do(); err != nil {
				failures <- what + ": " + err.Error()
			}
		})
	}
	dohAsk := func(c *dohClient, name string) func() error {
		query := buildQuery(t, 0, name, true)
		req := c.get(dnsParam(query))
		return func() error {
			resp, err := c.http.Do(req)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if want := echoWithQR(seenQuery{wire: query})[0]; resp.StatusCode != 200 || !bytes.Equal(body, want) {
				return fmt.Errorf("status %d, body %x, want 200 and %x", resp.StatusCode, body, want)
			}
			return nil
		}
	}
	doqAsk := func(c *doqClient, name string) func() error {
		query := doqQuery(t, name)
		s := c.stream()
		sendDoQ(t, s, query)
		return func() error {
			data, err := readDoQ(t, s)
			if want := withID0(echoWithQR(seenQuery{wire: query})[0]); !errors.Is(err, io.EOF) || len(data) < 2 || !bytes.Equal(data[2:], want) {
				return fmt.Errorf("err %v, data %x, want the echo %x", err, data, want)
			}
			return nil
		}
	}
	var dohClients []*dohClient
	var doqClients []*doqClient
	for i := range conns {
		c := newDoHClient(t, dohAddr, m, dohOptions{h2: true})
		if resp, _ := c.do(c.get(dnsParam(buildQuery(t, 0, "warm.example.", true)))); resp.StatusCode != 200 { // one HTTP/2 connection per client
			t.Fatalf("warm-up request: status %d", resp.StatusCode)
		}
		r.nextQuery()
		q := dialDoQ(t, doqAddr, m, "")
		dohClients, doqClients = append(dohClients, c), append(doqClients, q)
		for j := range perConn / 2 {
			ask("DoH held", dohAsk(c, fmt.Sprintf("held%d-%d.example.", i, j)))
			ask("DoQ held", doqAsk(q, fmt.Sprintf("held%d-%d.example.", i, j)))
		}
	}
	for range maxMuxInflight / 2 {
		r.nextQuery()
	}
	for i := range conns { // the second half, so no connection has more than 16 waiting on the client side
		for j := perConn / 2; j < perConn; j++ {
			ask("DoH held", dohAsk(dohClients[i], fmt.Sprintf("held%d-%d.example.", i, j)))
			ask("DoQ held", doqAsk(doqClients[i], fmt.Sprintf("held%d-%d.example.", i, j)))
		}
	}
	for range maxMuxInflight / 2 {
		r.nextQuery() // the whole budget is in flight
	}
	overDoH := newDoHClient(t, dohAddr, m, dohOptions{h2: true}) // new connections: the others have all their streams in use
	ask("DoH over the budget", dohAsk(overDoH, "over.example."))
	ask("DoQ over the budget", doqAsk(dialDoQ(t, doqAddr, m, ""), "over.example."))
	eventually(t, "the queries over the budget to be waiting", func() bool {
		return strings.Contains(r.logs.joined(), "DoH and DoQ queries in flight")
	})
	for range 2 {
		tokens <- struct{}{}
	}
	for range 2 {
		if q := r.nextQuery(); !bytes.Contains(q.wire, []byte("over")) {
			t.Fatalf("after two held queries finished the decider got %x, want the queries that waited", q.wire)
		}
	}
	for range maxMuxInflight - 2 {
		tokens <- struct{}{}
	}
	wg.Wait()
	close(failures)
	for f := range failures {
		t.Error(f)
	}
}

// Issue #5174: TCP and DoT queries of all connections share a budget of 512, and a query over it waits. A connection
// that waits takes the first slot that frees, whichever connection it was of: 16 connections hold the budget, a 17th
// sends 4 slow names and a fast one, and the fast one is answered after 5 of the others' queries finish, while its own
// slow ones are still held.
func TestTCPAndDoTQueriesShareABudgetOf512AndWaitForASlot(t *testing.T) {
	const conns, perConn, budget = 16, 32, 512
	r := newRig(t, rigConfig{acl: aclMixed})
	tokens, slow := make(chan struct{}, budget), make(chan struct{})
	t.Cleanup(sync.OnceFunc(func() { close(slow) }))
	var now, peak atomic.Int64
	r.autoAnswer(func(q decidedQuery) []byte {
		n := now.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		defer now.Add(-1)
		switch {
		case bytes.Contains(q.wire, []byte("held")):
			select {
			case <-tokens:
			case <-slow:
			}
		case bytes.Contains(q.wire, []byte("slow")):
			<-slow
		}
		return echoAnswer(q)
	})
	var clients []net.Conn
	for range conns {
		c := r.tcpClient("")
		for id := range perConn {
			tcpSend(t, c, buildQuery(t, uint16(id+1), "held.example.", true))
		}
		clients = append(clients, c)
	}
	for range budget {
		r.nextQuery()
	}
	x := r.tcpClient(otherClient)
	for id := uint16(1); id <= 4; id++ {
		tcpSend(t, x, buildQuery(t, id, "slow.example.", true))
	}
	tcpSend(t, x, buildQuery(t, 5, "fast.example.", true))
	eventually(t, "the 17th connection to be waiting", func() bool {
		return strings.Contains(r.logs.joined(), "TCP and DoT queries in flight")
	})
	r.requireNoOtherQuery()
	for range 5 {
		tokens <- struct{}{}
	}
	if id := queryID(tcpReply(t, x)); id != 5 {
		t.Fatalf("the 17th connection's first reply is for query %d, want the fast one (5)", id)
	}
	for range conns*perConn - 5 {
		tokens <- struct{}{}
	}
	for _, c := range clients {
		for range perConn {
			tcpReply(t, c)
		}
	}
	if p := peak.Load(); p > budget {
		t.Fatalf("%d TCP queries were in flight at once, want at most %d", p, budget)
	}
}

// One DoQ connection has at most 32 query streams open at once.
func TestADoQConnectionHasAtMost32QueryStreams(t *testing.T) {
	r, m, addr := newDoQRig(t, rigConfig{})
	hold := make(chan struct{})
	t.Cleanup(sync.OnceFunc(func() { close(hold) }))
	r.autoAnswer(func(q decidedQuery) []byte { <-hold; return echoAnswer(q) })
	c := dialDoQ(t, addr, m, "")
	for range 32 {
		sendDoQ(t, c.stream(), doqQuery(t, "held.example."))
	}
	for range 32 {
		r.nextQuery()
	}
	if s, err := c.conn.OpenStream(); err == nil {
		t.Fatalf("a 33rd query stream (%d) was opened while 32 are in flight", s.StreamID())
	}
}

// A DoH server tells HTTP/2 clients that it takes at most 32 streams of one connection at once (SETTINGS).
func TestADoHConnectionTakesAtMost32Streams(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed})
	m := newTLSMaterial(t)
	if v := dohMaxStreams(t, r.serveDoH(m), m); v != 32 {
		t.Fatalf("SETTINGS_MAX_CONCURRENT_STREAMS is %d, want 32", v)
	}
}

// dohMaxStreams is the SETTINGS_MAX_CONCURRENT_STREAMS the DoH server at addr sends.
func dohMaxStreams(t *testing.T, addr netip.AddrPort, m tlsMaterial) uint32 {
	t.Helper()
	c, err := tls.Dial("tcp4", addr.String(), m.clientConfig("h2"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(watchdog))
	if _, err := io.WriteString(c, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	f := http2.NewFramer(c, c)
	if err := f.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	for {
		frame, err := f.ReadFrame()
		if err != nil {
			t.Fatalf("no SETTINGS from the server: %v", err)
		}
		if s, ok := frame.(*http2.SettingsFrame); ok && !s.IsAck() {
			v, ok := s.Value(http2.SettingMaxConcurrentStreams)
			if !ok {
				t.Fatal("the server's SETTINGS set no SETTINGS_MAX_CONCURRENT_STREAMS")
			}
			return v
		}
	}
}

// The overload answer of each transport, for a query that waited its whole time limit for a slot: SERVFAIL with the
// query's ID on TCP and DoT, SERVFAIL with ID 0 on DoQ, 503 with Retry-After: 1 on DoH. The decider never sees one.
func TestAQueryThatWaitedPastItsLimitGetsItsTransportsOverloadAnswer(t *testing.T) {
	r := newRig(t, rigConfig{acl: aclMixed, timeout: 100 * time.Millisecond, grace: 50 * time.Millisecond})
	r.autoAnswer(echoAnswer)
	m := newTLSMaterial(t)
	dotAddr, dohAddr, doqAddr := r.serveDoT(m), r.serveDoH(m), r.serveDoQ(m)
	for _, b := range []*queryBudget{r.g.tcpQueries, r.g.muxQueries} { // both budgets full, held by nobody's query
		for range cap(b.slots) {
			if !b.take(r.g.ctx, r.g.logf) {
				t.Fatal("could not fill the budget")
			}
		}
		t.Cleanup(func() {
			for range cap(b.slots) {
				b.release()
			}
		})
	}
	wantTCP := func(what string, c net.Conn) {
		t.Helper()
		query := buildQuery(t, 7, what+".example.", true)
		tcpSend(t, c, query)
		if got := tcpReply(t, c); !bytes.Equal(got, buildServfail(query)) {
			t.Errorf("%s: got %x, want SERVFAIL %x", what, got, buildServfail(query))
		}
	}
	wantTCP("tcp", r.tcpClient(""))
	wantTCP("dot", dialDoT(t, dotAddr, m, ""))

	doh := newDoHClient(t, dohAddr, m, dohOptions{h2: true})
	resp, _ := doh.do(doh.get(dnsParam(buildQuery(t, 0, "doh.example.", true))))
	if resp.StatusCode != 503 || resp.Header.Get("Retry-After") != "1" {
		t.Errorf("doh: got %d with Retry-After %q, want 503 with 1", resp.StatusCode, resp.Header.Get("Retry-After"))
	}

	query := doqQuery(t, "doq.example.")
	s := dialDoQ(t, doqAddr, m, "").stream()
	sendDoQ(t, s, query)
	if data, err := readDoQ(t, s); !errors.Is(err, io.EOF) || len(data) < 2 || !bytes.Equal(data[2:], buildServfail(query)) {
		t.Errorf("doq: got %x (%v), want SERVFAIL %x", data, err, buildServfail(query))
	}
	r.requireNoOtherQuery()
}
