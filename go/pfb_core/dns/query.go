package dns

import (
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/local"

	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// forwarder sends one wire to Unbound as the client and returns Unbound's reply; nil means none.
type forwarder func(ctx context.Context, wire []byte) []byte

// decideFunc is (*decider.Frontend).Resolve: the decision for one query, nil for a dropped packet. fwd asks Unbound as
// the client; transport is one of transportNames, listenerIP and listenerInterface are "" when the query did not
// reach an address of the gateway.
type decideFunc func(wire []byte, clientIP string, fwd func([]byte) []byte, transport, listenerIP, listenerInterface string) []byte

// clientTransport names the accepted listener, not the upstream exchange.
type clientTransport byte

const (
	clientTCP clientTransport = iota
	clientUDP
	clientDoT
	clientDoH
	clientDoQ
)

// transportNames are the labels the decider logs and counts a query under.
var transportNames = [...]string{clientTCP: "TCP", clientUDP: "UDP", clientDoT: "DoT", clientDoH: "DoH", clientDoQ: "DoQ"}

const maxWire = 65535 // the largest DNS message

const (
	// The query budgets bound what queries in flight cost: each holds an upstream socket and up to three DNS messages of
	// 64 KiB, and a DoH or DoQ query that waits for a slot holds its own. With the connection limits they keep ordinary
	// load near 1 GB and the hostile worst case near 1.5 GB (docs/misc/dns-gateway-transports.md, "Memory").
	maxUDPInflight   = 512                    // concurrent UDP queries; more are dropped
	maxTCPInflight   = 512                    // TCP and DoT queries in flight together; more wait for a slot
	maxMuxInflight   = 512                    // DoH and DoQ queries in flight together; more wait for a slot
	maxTCPConns      = 128                    // TCP and DoT connections at once; more are closed at accept
	maxDoHConns      = 128                    // DoH connections at once; more are closed at accept
	maxDoQConns      = 128                    // DoQ connections at once; more are refused before their handshake
	connPipeline     = 32                     // queries of one TCP or DoT connection in flight at once; the connection is not read past them
	defaultTCPIdle   = 30 * time.Second       // Unbound's tcp-idle-timeout default
	defaultGrace     = time.Second            // added to 2 x timeout for the whole query
	defaultHandshake = 10 * time.Second       // TLS handshake, PROXY header and request headers of a new connection
	defaultCloseWait = 250 * time.Millisecond // a DoT peer gets this long to take close_notify before the TCP connection is cut
	defaultStopWait  = 500 * time.Millisecond // each of stop()'s two waits; under the rc stop loop's 5 s KILL
	// What one client address may hold of each shared budget, keyed by the full address (a pfSense LAN is one /64: keying by
	// prefix would make every IPv6 host there share one budget). Half of each budget, so no address takes a whole one.
	// Budgets that wait have none: a query over one is not refused, and every client waits its turn.
	maxUDPPerAddr = maxUDPInflight / 2
	maxTCPPerAddr = maxTCPConns / 2
	maxDoHPerAddr = maxDoHConns / 2
	maxDoQPerAddr = maxDoQConns / 2
)

// limitLogInterval is the least time between two lines of one limit: its latch re-arms when the clients drain, which
// they can do round after round, and the log is not rotated.
const limitLogInterval = 30 * time.Second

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

// gateway is the serving state shared by every listener: who may ask, who decides, where Unbound is.
type gateway struct {
	acl                                            *ACL
	decide                                         decideFunc // the in-process decider's Resolve
	up                                             *upstream
	timeout                                        time.Duration // wait for Unbound per exchange
	grace                                          time.Duration
	tcpIdle                                        time.Duration // idle limit for reading a query and for writing a reply
	handshake                                      time.Duration // limit for a TLS handshake, a PROXY header, request headers and a DoQ query read
	doqHandshakeIdle                               time.Duration // QUIC handshake idle timeout, read when the DoQ listener starts; production is 5s
	closeBound                                     time.Duration // limit for sending close_notify
	stopBound                                      time.Duration // limit for each of stop()'s waits for the serving goroutines
	logf                                           func(format string, args ...any)
	udpPerAddr, tcpPerAddr, dohPerAddr, doqPerAddr int    // per-address shares of the budgets below; a test lifts one to look at the global cap alone
	doqAccepted                                    func() // test seam: DoQ's accept loop calls it with a connection taken and not yet registered
	doqListenerClosed                              func() // test seam: DoQ's closer calls it once ln.Close() has returned, before it waits for the accept loop
	clientsClosed                                  func() // test seam: stop() calls it once it has closed the client connections, before its second wait

	ddr                *ddr         // issue #3583: answers resolver.arpa. itself, after the ACL and before the decider; nil = off
	names              *nameAnswers // issue #3694: answers A and AAAA for the DNS name, after the ACL and DDR; nil = no DNS name
	listenerInterfaces atomic.Pointer[map[netip.Addr]string]
	router             atomic.Pointer[forward.Router] // #4298: what the decider forwards goes through it; nil: to Unbound alone
	records            atomic.Pointer[local.Table]    // #4298: the local records, answered before the decider; nil: none

	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup // every serving goroutine; stop() waits for them
	queries idleGroup      // UDP queries from their datagram to the end of their handler, reply included

	udpInflight, tcpConns                  atomic.Int64
	udpOverload, tcpOverload               atomic.Bool // one log line per burst: set when logged, cleared when drained
	udpFloor, tcpFloor                     logFloor    // and at most one per limitLogInterval
	tcpQueries, muxQueries                 *queryBudget
	dohConns, doqConns                     *connLimit
	udpAddrs, tcpAddrs, dohAddrs, doqAddrs addrLimit // what each client address holds of the budgets above

	mu      sync.Mutex
	closers []*closer // what stop() closes besides client connections: listeners, servers
	clients map[net.Conn]struct{}

	now            func() time.Time // the clock of the decider-failure log window and of the limits' log floors; a test sets it
	deciderFailure struct {         // when decideSafely last logged a panic of the decider
		sync.Mutex
		logged time.Time
	}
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

func newGateway(acl *ACL, decide decideFunc, up *upstream, timeout time.Duration, logf func(format string, args ...any)) *gateway {
	g := &gateway{
		acl: acl, up: up, timeout: timeout, grace: defaultGrace, tcpIdle: defaultTCPIdle, handshake: defaultHandshake, doqHandshakeIdle: defaultDoQHandshakeIdle, logf: logf,
		closeBound: defaultCloseWait, stopBound: defaultStopWait,
		udpPerAddr: maxUDPPerAddr, tcpPerAddr: maxTCPPerAddr, dohPerAddr: maxDoHPerAddr, doqPerAddr: maxDoQPerAddr,
		clients:    map[net.Conn]struct{}{},
		tcpQueries: newQueryBudget("TCP and DoT queries", maxTCPInflight), muxQueries: newQueryBudget("DoH and DoQ queries", maxMuxInflight),
		dohConns: newConnLimit("DoH", maxDoHConns), doqConns: newConnLimit("DoQ", maxDoQConns),
	}
	g.now = time.Now
	clock := func() time.Time { return g.now() }
	for _, f := range []*logFloor{&g.udpFloor, &g.tcpFloor, &g.tcpQueries.floor, &g.muxQueries.floor, &g.dohConns.floor, &g.doqConns.floor,
		&g.udpAddrs.floor, &g.tcpAddrs.floor, &g.dohAddrs.floor, &g.doqAddrs.floor} {
		f.now = clock
	}
	g.ctx, g.cancel = context.WithCancel(context.Background())
	g.decide = decide
	return g
}

// disposition is what a client's packet is owed before the decider is asked.
type disposition int

const (
	toDecider disposition = iota // ask the decider
	replyNow                     // send the returned reply
	discard                      // send nothing; a TCP connection stays open
	hangUp                       // ACL deny: send nothing; a TCP connection is closed
)

// screen applies what never needs the decider: no header or a response (never answered, so no reflection
// loops), then the Resolver ACL, then DDR when it is on (issue #3583), then the DNS name's A and AAAA (issue #3694). local is
// the address the query reached on any transport; plain says it came over plain DNS, the only transport DDR designates on
// (it is handed no address on the others), and udp says it came as a datagram.
func (g *gateway) screen(client, local netip.Addr, plain, udp bool, wire []byte) (disposition, []byte) {
	if len(wire) < 12 || wire[2]&0x80 != 0 {
		return discard, nil
	}
	switch g.acl.Lookup(client) {
	case ACLDrop:
		return hangUp, nil
	case ACLRefuse:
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
	if reply := g.records.Load().Answer(wire); reply != nil {
		return replyNow, reply
	}
	return toDecider, nil
}

// via is fwd (Unbound) behind the forwarder while pfB-DNS forwards itself (#4298): Unbound is then its Unbound route.
func (g *gateway) via(fwd forwarder) forwarder {
	return func(ctx context.Context, w []byte) []byte {
		if r := g.router.Load(); r != nil {
			return r.Exchange(ctx, w, fwd)
		}
		return fwd(ctx, w)
	}
}

// installRouter serves c's forwarder in place of the one served (closed), notify telling the user of a fallback.
func (g *gateway) installRouter(c *forward.Config, notify func(string)) {
	var r *forward.Router
	if c != nil {
		probe := func(ctx context.Context, w []byte) []byte {
			loop := netip.MustParseAddrPort("127.0.0.1:53")
			header, err := proxyHeader(loop, loop, false)
			if err != nil {
				return nil
			}
			return g.up.exchangeUDP(ctx, header, w)
		}
		r = forward.New(*c, probe, notify, g.logf)
	}
	if old := g.router.Swap(r); old != nil {
		old.Close()
	}
}

// resolve asks the decider and serves its FORWARDs through fwd. nil means the decider dropped the query; a query whose
// 2 x timeout + grace has run out by the time the decider returns gets SERVFAIL built here.
func (g *gateway) resolve(ctx context.Context, client, listener netip.Addr, transport clientTransport, wire []byte, fwd forwarder) []byte {
	ctx, cancel := context.WithTimeout(ctx, 2*g.timeout+g.grace)
	defer cancel()
	listener = listener.Unmap().WithZone("")
	local, label := "", ""
	if listener.IsValid() && !listener.IsUnspecified() {
		local = listener.String()
		if table := g.listenerInterfaces.Load(); table != nil {
			label = (*table)[listener]
		}
	}
	answer := g.decideSafely(wire, addrKey(client).String(), func(w []byte) []byte { return fwd(ctx, w) }, transportNames[transport], local, label)
	if answer == nil { // a DROP stays no reply, however late
		return nil
	}
	if ctx.Err() != nil {
		return buildServfail(wire)
	}
	return answer
}

// deciderFailureLogInterval is the least time between two lines about a failed decider call: the Python decider's
// FAILURE_LOG_INTERVAL, so a decider that fails on every query does not fill the log.
const deciderFailureLogInterval = 30 * time.Second

// decideSafely is g.decide that a panic of the decider cannot take the process down through: as an exception of the
// Python decider was, the query is answered SERVFAIL and the panic value is logged, at most once per deciderFailureLogInterval.
func (g *gateway) decideSafely(wire []byte, clientIP string, fwd func([]byte) []byte, transport, listenerIP, listenerInterface string) (answer []byte) {
	defer func() {
		if r := recover(); r != nil {
			answer = buildServfail(wire)
			g.deciderFailure.Lock()
			now := g.now()
			log := g.deciderFailure.logged.IsZero() || now.Sub(g.deciderFailure.logged) >= deciderFailureLogInterval
			if log {
				g.deciderFailure.logged = now
			}
			g.deciderFailure.Unlock()
			if log {
				g.logf("decider failed on a query, answering SERVFAIL: %v", r)
			}
		}
	}()
	return g.decide(wire, clientIP, fwd, transport, listenerIP, listenerInterface)
}

// queryBudget is the queries a group of transports may have in flight at once. A query over it waits for a slot.
type queryBudget struct {
	what  string
	slots chan struct{}
	over  atomic.Bool // set when the wait of a burst is logged, cleared when the budget drains
	floor logFloor
}

func newQueryBudget(what string, max int) *queryBudget {
	return &queryBudget{what: what, slots: make(chan struct{}, max)}
}

// take waits for a slot until ctx ends; false means none freed in time. The first wait of a burst is logged, at most once
// per floor.
func (b *queryBudget) take(ctx context.Context, logf func(format string, args ...any)) bool {
	select {
	case b.slots <- struct{}{}:
		return true
	default:
	}
	if b.floor.arm(&b.over) {
		logf("%d %s in flight: new ones wait for a slot", cap(b.slots), b.what)
	}
	select {
	case b.slots <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (b *queryBudget) release() {
	<-b.slots
	if len(b.slots) == 0 {
		b.over.Store(false)
	}
}

// inFlight is the slots taken.
func (b *queryBudget) inFlight() int64 { return int64(len(b.slots)) }

// resolveShared is resolve under the budget DoH and DoQ share. The query waits for a slot within its whole-query limit,
// which the wait counts against; ok is false when none freed in time.
func (g *gateway) resolveShared(ctx context.Context, client, listener netip.Addr, transport clientTransport, wire []byte, fwd forwarder) (reply []byte, ok bool) {
	ctx, cancel := context.WithTimeout(ctx, 2*g.timeout+g.grace)
	defer cancel()
	if !g.muxQueries.take(ctx, g.logf) {
		return nil, false
	}
	defer g.muxQueries.release()
	return g.resolve(ctx, client, listener, transport, wire, fwd), true
}
