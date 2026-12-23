package main

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxUDPInflight   = 512                    // concurrent UDP queries, each holding an upstream socket; more are dropped
	maxMuxInflight   = 512                    // DoH and DoQ queries in flight together; more get 503 (DoH) or SERVFAIL (DoQ)
	maxTCPConns      = 128                    // TCP and DoT connections at once; more are closed at accept
	connPipeline     = 4                      // queries of one TCP or DoT connection in flight at once; the connection is not read past them
	maxDoHConns      = 128                    // DoH connections at once; more are closed at accept
	maxDoQConns      = 128                    // DoQ connections at once; more are refused before their handshake
	maxRefusedConns  = 8                      // connections of ACL-refused clients at once, apart from each of the three budgets above
	defaultTCPIdle   = 30 * time.Second       // Unbound's tcp-idle-timeout default
	defaultGrace     = time.Second            // added to 2 x timeout for the whole query
	defaultHandshake = 10 * time.Second       // TLS handshake, PROXY header and request headers of a new connection
	defaultCloseWait = 250 * time.Millisecond // a DoT peer gets this long to take close_notify before the TCP connection is cut
	defaultStopWait  = 500 * time.Millisecond // each of stop()'s two waits; with the decider's 3 s, under the rc stop loop's 5 s KILL
	// What one client address may hold of each shared budget, keyed by the full address (a pfSense LAN is one /64: keying by
	// prefix would make every IPv6 host there share one budget). Half of each budget, so no address takes a whole one.
	maxUDPPerAddr    = maxUDPInflight / 2
	maxMuxPerAddr    = maxMuxInflight / 2
	maxTCPPerAddr    = maxTCPConns / 2
	maxDoHPerAddr    = maxDoHConns / 2
	maxDoQPerAddr    = maxDoQConns / 2
	limitLogInterval = 30 * time.Second // one line per this long: the latch re-arms on every drain
)

// logFloor holds a limit's line to one per limitLogInterval of now (the gateway's clock; nil is time.Now).
type logFloor struct {
	now    func() time.Time
	mu     sync.Mutex
	logged time.Time
}

// due is whether the line may be logged now; it is then taken.
func (f *logFloor) due() bool {
	now := time.Now
	if f.now != nil {
		now = f.now
	}
	t := now()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.logged.IsZero() && t.Sub(f.logged) < limitLogInterval {
		return false
	}
	f.logged = t
	return true
}

// arm sets the burst latch over when the burst's line is to be logged now. A burst the floor holds back stays unlatched,
// so that a refusal of it once the floor has passed is logged.
func (f *logFloor) arm(over *atomic.Bool) bool {
	return !over.Load() && f.due() && over.CompareAndSwap(false, true)
}

// connLimit caps the connections of one transport; the refusals of one burst are logged once, at most once per floor.
type connLimit struct {
	what  string
	max   int64
	n     atomic.Int64
	over  atomic.Bool // set when the burst is logged, cleared when the clients have drained
	floor logFloor
}

func newConnLimit(what string, max int64) *connLimit { return &connLimit{what: what, max: max} }

// take reserves a slot; false means the limit is reached and the connection must be refused.
func (c *connLimit) take(logf func(format string, args ...any)) bool {
	if c.n.Add(1) <= c.max {
		return true
	}
	c.n.Add(-1)
	if c.floor.arm(&c.over) {
		logf("%s client limit of %d reached: refusing new connections until the clients drain", c.what, c.max)
	}
	return false
}

func (c *connLimit) release() {
	if c.n.Add(-1) == 0 {
		c.over.Store(false)
	}
}

// addrLimit caps what one client address holds of a shared budget. A newcomer over its share is refused; what the address
// already holds is never touched. The refusals of one burst are logged once, without naming the address, at most once per
// floor, and the latch re-arms when nothing is held any more.
type addrLimit struct {
	mu    sync.Mutex
	held  map[netip.Addr]int
	over  bool
	floor logFloor
}

// addrKey is the address as the ACL and the decider see it: IPv4-mapped IPv6 is IPv4, a zone is not part of who it is.
func addrKey(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// take reserves one of the max slots of a; false means a holds them all.
func (l *addrLimit) take(a netip.Addr, max int, what string, logf func(format string, args ...any)) bool {
	a = addrKey(a)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held[a] < max {
		if l.held == nil {
			l.held = map[netip.Addr]int{}
		}
		l.held[a]++
		return true
	}
	if !l.over && l.floor.due() {
		l.over = true
		logf("client address limit of %d %s reached: refusing that address's new ones until they drain", max, what)
	}
	return false
}

// move counts one of from's slots at to instead, whatever to already holds: a connection that changed address is
// counted where it is, never refused or evicted for it.
func (l *addrLimit) move(from, to netip.Addr) {
	from, to = addrKey(from), addrKey(to)
	l.mu.Lock()
	defer l.mu.Unlock()
	if n := l.held[from] - 1; n > 0 {
		l.held[from] = n
	} else {
		delete(l.held, from)
	}
	if l.held == nil {
		l.held = map[netip.Addr]int{}
	}
	l.held[to]++
}

func (l *addrLimit) release(a netip.Addr) {
	a = addrKey(a)
	l.mu.Lock()
	defer l.mu.Unlock()
	if n := l.held[a] - 1; n > 0 {
		l.held[a] = n
		return
	}
	delete(l.held, a)
	if len(l.held) == 0 {
		l.over = false
	}
}

// peerConn is one open connection a later deny can end.
type peerConn struct {
	peer   func() netip.Addr
	hangUp func()
}

// gateway is the serving state shared by every listener: who may ask, who decides, where Unbound is.
type gateway struct {
	acl                                                        *ACL
	dec                                                        atomic.Pointer[Decider] // the active decider; a query keeps the one it started on
	up                                                         *upstream
	timeout                                                    time.Duration // wait for Unbound per exchange
	grace                                                      time.Duration
	tcpIdle                                                    time.Duration // idle limit for reading a query and for writing a reply
	handshake                                                  time.Duration // limit for a TLS handshake, a PROXY header, request headers and a DoQ query read
	doqHandshakeIdle                                           time.Duration // QUIC handshake idle timeout, read when the DoQ listener starts; production is 5s
	closeBound                                                 time.Duration // limit for sending close_notify
	stopBound                                                  time.Duration // limit for each of stop()'s waits for the serving goroutines
	doqLinger                                                  time.Duration // from the last answer to the close of a DoQ connection whose client the ACL refuses
	logf                                                       func(format string, args ...any)
	udpPerAddr, muxPerAddr, tcpPerAddr, dohPerAddr, doqPerAddr int    // per-address shares of the budgets below; a test lifts one to look at the global cap alone
	doqAccepted                                                func() // test seam: DoQ's accept loop calls it with a connection taken and not yet registered
	dotHandshaken                                              func() // test seam: serveConn calls it once a DoT handshake has completed, before it serves
	doqListenerClosed                                          func() // test seam: DoQ's closer calls it once ln.Close() has returned, before it waits for the accept loop
	doqLetThrough                                              func() // test seam: a DoQ stream calls it once screen has let its query through
	deciderRead                                                func() // test seam: resolve calls it between reading the active decider and asking it

	ddr                *ddr         // issue #3583: answers resolver.arpa. itself, after the ACL and before the decider; nil = off
	names              *nameAnswers // issue #3694: answers A and AAAA for the DNS name, after the ACL and DDR; nil = no DNS name
	listenerInterfaces atomic.Pointer[map[netip.Addr]string]

	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup // every serving goroutine; stop() waits for them
	queries idleGroup      // UDP queries from their datagram to the end of their handler, reply included

	udpInflight, tcpConns                            atomic.Int64
	udpOverload, tcpOverload                         atomic.Bool // set when the burst is logged, cleared when the clients have drained
	muxInflight                                      atomic.Int64
	muxOverload                                      atomic.Bool
	udpFloor, tcpFloor, muxFloor                     logFloor // and at most one line per limitLogInterval
	dohConns, doqConns                               *connLimit
	tcpRefused, dohRefused, doqRefused               *connLimit // clients the ACL refuses when they connect: they are owed a REFUSED, not a slot of the budgets above
	udpAddrs, muxAddrs, tcpAddrs, dohAddrs, doqAddrs addrLimit  // what each client address holds of the budgets above

	mu        sync.Mutex
	closers   []*closer // what stop() closes besides client connections: listeners, servers
	clients   map[net.Conn]struct{}
	peers     map[*peerConn]struct{} // the open connections a deny ends (watchPeer)
	doqShares map[*doqShare]struct{} // every admitted DoQ connection's count in doqAddrs (followDoQMoves)

	dohBodies  bodyBudget // POST bodies held at once
	unwatchACL func()     // ends hangUpDenied's calls from Refresh; stop() calls it

	now func() time.Time // the clock of the limits' log floors; a test sets it
}

// idleGroup is a WaitGroup whose Add may race with Wait: a test waits for the queries sent so far, then sends
// more, and no happens-before edge runs through the network between the two.
type idleGroup struct {
	mu   sync.Mutex
	n    int
	idle chan struct{} // closed when n returns to 0; made by the first waiter
}

func (q *idleGroup) Add(delta int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.n += delta; q.n == 0 && q.idle != nil {
		close(q.idle)
		q.idle = nil
	}
}

func (q *idleGroup) Done() { q.Add(-1) }

func (q *idleGroup) busy() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.n > 0
}

func (q *idleGroup) Wait() {
	q.mu.Lock()
	if q.n == 0 {
		q.mu.Unlock()
		return
	}
	if q.idle == nil {
		q.idle = make(chan struct{})
	}
	idle := q.idle
	q.mu.Unlock()
	<-idle
}

func newGateway(acl *ACL, dec *Decider, up *upstream, timeout time.Duration, logf func(format string, args ...any)) *gateway {
	g := &gateway{
		acl: acl, up: up, timeout: timeout, grace: defaultGrace, tcpIdle: defaultTCPIdle, handshake: defaultHandshake, doqHandshakeIdle: defaultDoQHandshakeIdle, logf: logf,
		closeBound: defaultCloseWait, stopBound: defaultStopWait, doqLinger: refuseLinger,
		udpPerAddr: maxUDPPerAddr, muxPerAddr: maxMuxPerAddr, tcpPerAddr: maxTCPPerAddr, dohPerAddr: maxDoHPerAddr, doqPerAddr: maxDoQPerAddr,
		clients:    map[net.Conn]struct{}{},
		peers:      map[*peerConn]struct{}{},
		doqShares:  map[*doqShare]struct{}{},
		dohBodies:  bodyBudget{max: maxDoHBodies},
		unwatchACL: func() {},
		dohConns:   newConnLimit("DoH", maxDoHConns), doqConns: newConnLimit("DoQ", maxDoQConns),
		tcpRefused: newConnLimit("ACL-refused TCP and DoT", maxRefusedConns),
		dohRefused: newConnLimit("ACL-refused DoH", maxRefusedConns), doqRefused: newConnLimit("ACL-refused DoQ", maxRefusedConns),
	}
	g.now = time.Now
	// Read g.now at log time: a test replaces it after newGateway returns.
	clock := func() time.Time { return g.now() }
	for _, f := range []*logFloor{&g.udpFloor, &g.tcpFloor, &g.muxFloor, &g.dohConns.floor, &g.doqConns.floor,
		&g.tcpRefused.floor, &g.dohRefused.floor, &g.doqRefused.floor,
		&g.udpAddrs.floor, &g.muxAddrs.floor, &g.tcpAddrs.floor, &g.dohAddrs.floor, &g.doqAddrs.floor} {
		f.now = clock
	}
	g.ctx, g.cancel = context.WithCancel(context.Background())
	g.dec.Store(dec)
	if acl != nil {
		g.unwatchACL = acl.watchServed(g.hangUpDenied)
	}
	return g
}

// watchPeer lists an open connection for hangUpDenied, then judges its peer once more: a deny served between the caller's
// own check and the listing is seen by one of the two. denied means the peer is denied now and the caller ends the
// connection itself. The connection calls unwatch when it closes, so the list holds open connections only.
func (g *gateway) watchPeer(peer func() netip.Addr, hangUp func()) (unwatch func(), denied bool) {
	p := &peerConn{peer: peer, hangUp: hangUp}
	g.mu.Lock()
	g.peers[p] = struct{}{}
	g.mu.Unlock()
	unwatch = func() {
		g.mu.Lock()
		delete(g.peers, p)
		g.mu.Unlock()
	}
	return unwatch, g.acl.Lookup(addrKey(peer())) == ACLDrop
}

// hangUpDenied ends every listed connection whose peer the ACL now denies. Refresh calls it once new rows serve. A
// peer now refused keeps its connection until its next query, which is answered REFUSED. No lock is held while a connection is ended. The
// hang-ups run at once, not one after another: ending a DoQ connection waits for it to close, and Refresh waits for them.
func (g *gateway) hangUpDenied() {
	g.mu.Lock()
	peers := slices.Collect(maps.Keys(g.peers))
	g.mu.Unlock()
	var wg sync.WaitGroup
	for _, p := range peers {
		if g.acl.Lookup(addrKey(p.peer())) == ACLDrop {
			wg.Go(p.hangUp)
		}
	}
	wg.Wait()
}

// disposition is what a client's packet is owed before the decider is asked.
type disposition int

const (
	toDecider disposition = iota // ask the decider
	replyNow                     // send the returned reply
	discard                      // send nothing; a TCP connection stays open
	hangUp                       // ACL deny: send nothing; a TCP connection is closed
)

// screen applies what never needs the decider: the Resolver ACL's deny first, whatever the packet is, so that a denied
// client is hung up on by any frame it sends; then no header or a response (never answered, so no reflection loops); then
// the ACL's refuse; then DDR when it is on (issue #3583), then the DNS name's A and AAAA (issue #3694). local is the address
// the query reached on any transport; plain says it came over plain DNS, the only transport DDR designates on (it is handed
// no address on the others), and udp says it came as a datagram.
func (g *gateway) screen(client, local netip.Addr, plain, udp bool, wire []byte) (disposition, []byte) {
	action := g.acl.Lookup(client)
	if action == ACLDrop {
		return hangUp, nil
	}
	if len(wire) < 12 || wire[2]&0x80 != 0 {
		return discard, nil
	}
	if action == ACLRefuse {
		return replyNow, buildRefused(wire)
	}
	if g.ddr != nil {
		designated := local
		if !plain {
			designated = netip.Addr{}
		}
		if reply := g.ddr.answer(wire, designated, udp); reply != nil {
			return replyNow, reply
		}
	}
	if g.names != nil {
		if reply := g.names.answer(wire, local, udp); reply != nil {
			return replyNow, reply
		}
	}
	return toDecider, nil
}

// resolve asks the decider and serves its FORWARDs through fwd. nil
// means the decider dropped the query; a decider that fails or does not decide within 2 x timeout + grace gets
// SERVFAIL built here.
func (g *gateway) resolve(ctx context.Context, client, listener netip.Addr, transport clientTransport, wire []byte, fwd forwarder) []byte {
	ctx, cancel := context.WithTimeout(ctx, 2*g.timeout+g.grace)
	defer cancel()
	listener = listener.Unmap().WithZone("")
	label := ""
	if table := g.listenerInterfaces.Load(); table != nil && listener.IsValid() && !listener.IsUnspecified() {
		label = (*table)[listener]
	}
	dec := g.dec.Load()
	if g.deciderRead != nil {
		g.deciderRead()
	}
	answer, err := g.decide(ctx, dec, client, listener, label, transport, wire, fwd)
	if err != nil {
		return buildServfail(wire)
	}
	return answer
}

// decide asks dec. A query that dec refused because a restart retired it before the query registered (nothing was sent
// to it) is asked of the active decider, once; every other failure is the query's.
func (g *gateway) decide(ctx context.Context, dec *Decider, client, listener netip.Addr, label string, transport clientTransport, wire []byte, fwd forwarder) ([]byte, error) {
	answer, err := dec.Decide(ctx, client, listener, label, transport, wire, fwd)
	if errors.Is(err, errDeciderRetired) {
		return g.dec.Load().Decide(ctx, client, listener, label, transport, wire, fwd)
	}
	return answer, err
}

// resolveShared is resolve under the cap DoH and DoQ share: they carry many queries on one connection, so their
// queries in flight (each holds an upstream socket) are counted apart from UDP's. ok is false over the cap.
func (g *gateway) resolveShared(ctx context.Context, client, listener netip.Addr, transport clientTransport, wire []byte, fwd forwarder) (reply []byte, ok bool) {
	release, ok := g.holdMux(client)
	if !ok {
		return nil, false
	}
	defer release()
	return g.resolve(ctx, client, listener, transport, wire, fwd), true
}

// holdMux takes client's share of the DoH and DoQ queries and a place under maxMuxInflight. ok is false, with nothing
// taken, when either is full; release gives both back and may be called more than once.
func (g *gateway) holdMux(client netip.Addr) (release func(), ok bool) {
	if !g.muxAddrs.take(client, g.muxPerAddr, "DoH and DoQ queries", g.logf) {
		return nil, false
	}
	if !g.takeMuxPlace() {
		g.muxAddrs.release(client)
		return nil, false
	}
	return sync.OnceFunc(func() {
		g.releaseMuxPlace()
		g.muxAddrs.release(client)
	}), true
}

// takeMuxPlace takes one of the maxMuxInflight places; false over the cap, logged once a burst.
func (g *gateway) takeMuxPlace() bool {
	if g.muxInflight.Add(1) > maxMuxInflight {
		g.muxInflight.Add(-1)
		if g.muxFloor.arm(&g.muxOverload) {
			g.logf("%d DoH and DoQ queries in flight: refusing new ones until they drain", maxMuxInflight)
		}
		return false
	}
	return true
}

func (g *gateway) releaseMuxPlace() {
	if g.muxInflight.Add(-1) == 0 {
		g.muxOverload.Store(false)
	}
}
