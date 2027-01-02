package dns

import (
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/local"

	"context"
	"maps"
	"net"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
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

// answeredFunc is (*decider.Frontend).Answered: it logs and counts a reply that the decider was not asked for.
type answeredFunc func(wire []byte, clientIP string, reply []byte, transport, listenerIP, listenerInterface string)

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
	// load near 1 GB and the hostile worst case near 1.5 GB (docs/misc/dns-gateway-transports.md, "Memory"). They and
	// defaultTCPIdle are the defaults of Limits, which an administrator may change (#5728).
	maxUDPInflight   = 512                    // concurrent UDP queries; more are dropped
	maxTCPInflight   = 512                    // TCP and DoT queries in flight together; more wait for a slot
	maxMuxInflight   = 512                    // DoH and DoQ queries in flight together; more wait for a slot
	maxTCPConns      = 128                    // TCP and DoT connections at once; more are closed at accept
	maxDoHConns      = 128                    // DoH connections at once; more are closed at accept
	maxDoQConns      = 128                    // DoQ connections at once; more are refused before their handshake
	maxConnQueries   = 32                     // queries of one TCP or DoT connection in flight at once (it is not read past them); streams of a DoH or DoQ one
	defaultTCPIdle   = 30 * time.Second       // Unbound's tcp-idle-timeout default
	defaultGrace     = time.Second            // added to 2 x timeout for the whole query
	defaultHandshake = 10 * time.Second       // TLS handshake, PROXY header and request headers of a new connection
	defaultCloseWait = 250 * time.Millisecond // a DoT peer gets this long to take close_notify before the TCP connection is cut
	defaultStopWait  = 500 * time.Millisecond // each of stop()'s two waits; under the rc stop loop's 5 s KILL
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

func newConnLimit(what string, max int) *connLimit { return &connLimit{what: what, max: int64(max)} }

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

// gateway is the serving state shared by every listener: who may ask, who decides, where Unbound is.
type gateway struct {
	acl               *ACL
	decide            decideFunc   // the in-process decider's Resolve
	answered          answeredFunc // the decider's Answered; nil: nobody logs what pfB-DNS answers itself
	up                *upstream
	timeout           time.Duration // wait for Unbound per exchange
	grace             time.Duration
	limits            Limits        // no field zero (setLimits)
	tcpIdle           time.Duration // idle limit for reading a query and for writing a reply
	handshake         time.Duration // limit for a TLS handshake, a PROXY header, request headers and a DoQ query read
	doqHandshakeIdle  time.Duration // QUIC handshake idle timeout, read when the DoQ listener starts; production is 5s
	closeBound        time.Duration // limit for sending close_notify
	stopBound         time.Duration // limit for each of stop()'s waits for the serving goroutines
	logf              func(format string, args ...any)
	doqAccepted       func() // test seam: DoQ's accept loop calls it with a connection taken and not yet registered
	dotHandshaken     func() // test seam: serveConn calls it once a DoT handshake has completed, before it serves
	doqListenerClosed func() // test seam: DoQ's closer calls it once ln.Close() has returned, before it waits for the accept loop
	clientsClosed     func() // test seam: stop() calls it once it has closed the client connections, before its second wait

	ddr                *ddr         // issue #3583: answers resolver.arpa. itself, after the ACL and before the decider; nil = off
	names              *nameAnswers // issue #3694: answers A and AAAA for the DNS name, after the ACL and DDR; nil = no DNS name
	listenerInterfaces atomic.Pointer[map[netip.Addr]string]
	router             atomic.Pointer[forward.Router] // #4298: what the decider forwards goes through it; nil: to Unbound alone
	records            *atomic.Pointer[local.Table]   // #4298: the local records, answered before the decider; nil: none
	pinholes           Pinholes                       // #5744: opens the addresses of a reply to its client; nil: nothing does

	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup // every serving goroutine; stop() waits for them
	queries idleGroup      // UDP queries from their datagram to the end of their handler, reply included

	udpInflight, tcpConns    atomic.Int64
	udpOverload, tcpOverload atomic.Bool // one log line per burst: set when logged, cleared when drained
	udpFloor, tcpFloor       logFloor    // and at most one per limitLogInterval
	tcpQueries, muxQueries   *queryBudget
	dohConns, doqConns       *connLimit

	mu      sync.Mutex
	closers []*closer // what stop() closes besides client connections: listeners, servers
	clients map[net.Conn]struct{}
	peers   map[*peerConn]struct{} // the open connections a deny ends (watchPeer)

	unwatchACL func() // ends hangUpDenied's calls from the ACL; stop() calls it

	now            func() time.Time // the clock of the decider-failure log window and the limits' log floors; a test sets it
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
		acl: acl, up: up, timeout: timeout, grace: defaultGrace, handshake: defaultHandshake, doqHandshakeIdle: defaultDoQHandshakeIdle, logf: logf,
		closeBound: defaultCloseWait, stopBound: defaultStopWait,
		clients: map[net.Conn]struct{}{}, peers: map[*peerConn]struct{}{}, now: time.Now, records: &atomic.Pointer[local.Table]{},
	}
	g.setLimits(Limits{})
	g.ctx, g.cancel = context.WithCancel(context.Background())
	g.decide = decide
	g.unwatchACL = func() {}
	if acl != nil {
		g.unwatchACL = acl.watch(g.hangUpDenied)
	}
	return g
}

// addrKey is the address as the ACL sees it: IPv4-mapped IPv6 is IPv4, a zone is not part of who it is.
func addrKey(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// peerConn is one open client connection whose client is its peer: peer is that address now, hangUp ends the connection.
type peerConn struct {
	peer   func() netip.Addr
	hangUp func()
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

// hangUpDenied ends every listed connection whose peer the ACL now denies; the ACL calls it once new rows serve. A refused
// peer keeps its connection and is answered REFUSED per query, as before. No lock is held while a connection is ended. The
// hang-ups run at once, not one after another: ending a DoQ connection waits for it to close, and Set waits for them all.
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

// setLimits has the gateway serve with l. Before it serves only: what is served counts against the budgets it replaces.
func (g *gateway) setLimits(l Limits) {
	l = l.orDefaults()
	g.limits, g.tcpIdle = l, l.Idle
	g.tcpQueries, g.muxQueries = newQueryBudget("TCP and DoT queries", l.TCPQueries), newQueryBudget("DoH and DoQ queries", l.MuxQueries)
	g.dohConns, g.doqConns = newConnLimit("DoH", l.DoHConns), newConnLimit("DoQ", l.DoQConns)
	clock := func() time.Time { return g.now() }
	for _, f := range []*logFloor{&g.udpFloor, &g.tcpFloor, &g.tcpQueries.floor, &g.muxQueries.floor, &g.dohConns.floor, &g.doqConns.floor} {
		f.now = clock
	}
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
// the query reached on any transport, which DDR is handed for plain DNS alone, the only transport it designates on; listener is the
// address for the log (listenerNames). The reply is ready to send.
func (g *gateway) screen(client, local, listener netip.Addr, transport clientTransport, wire []byte) (disposition, []byte) {
	disp, reply := g.screened(client, local, listener, transport, wire)
	return disp, g.ready(client, transport == clientUDP, wire, reply)
}

// screened is screen before its reply is made ready, with what pfB-DNS answered itself logged.
func (g *gateway) screened(client, local, listener netip.Addr, transport clientTransport, wire []byte) (disposition, []byte) {
	disp, reply, by := g.judge(client, local, transport == clientUDP || transport == clientTCP, transport == clientUDP, wire)
	if by != "" && g.answered != nil {
		ip, label := g.listenerNames(listener)
		g.decideSafely(func(w []byte, client string, _ func([]byte) []byte, transport, ip, label string) []byte {
			g.answered(w, client, reply, transport, ip, label)
			return nil
		}, wire, addrKey(client).String(), nil, transportNames[transport], ip, label)
	}
	return disp, reply
}

// judge is screen before its reply is made ready, and what of pfB-DNS made the reply; "" for a refusal. Traces use it too.
func (g *gateway) judge(client, local netip.Addr, plain, udp bool, wire []byte) (disp disposition, reply []byte, by string) {
	action := g.acl.LookupAt(client, local)
	if action == ACLDrop {
		return hangUp, nil, ""
	}
	if len(wire) < 12 || wire[2]&0x80 != 0 {
		return discard, nil, ""
	}
	if action == ACLRefuse {
		return replyNow, buildRefused(wire), ""
	}
	if reply, by = g.own(local, plain, udp, wire); reply != nil {
		return replyNow, reply, by
	}
	return toDecider, nil, ""
}

// What answers a query before the decider, as a trace names it.
const (
	ownDDR   = "ddr"
	ownName  = "dns_name"
	ownLocal = "local_record"
)

// own is what pfB-DNS answers itself, and by what; nil when it asks the decider. A query that the forwarder refuses, such as one
// with an unknown EDNS version or for a zone transfer, goes on as for any other name (#6538): the forwarder refuses it, or Unbound does
// what it does with such a query.
func (g *gateway) own(local netip.Addr, plain, udp bool, wire []byte) (reply []byte, by string) {
	if reply, by = g.ownAnswer(local, plain, udp, wire); reply == nil {
		return nil, ""
	}
	if _, refused := forward.Refuse(wire); refused {
		return nil, ""
	}
	return reply, by
}

func (g *gateway) ownAnswer(local netip.Addr, plain, udp bool, wire []byte) (reply []byte, by string) {
	if g.ddr != nil {
		designated := local
		if !plain {
			designated = netip.Addr{}
		}
		if reply := g.ddr.answer(wire, designated, udp); reply != nil {
			return reply, ownDDR
		}
	}
	if g.names != nil {
		if reply := g.names.answer(wire, local, udp); reply != nil {
			return reply, ownName
		}
	}
	return forward.WithOPT(wire, g.records.Load().Answer(wire)), ownLocal
}

// replying is reply as it goes to the client: what a datagram cannot hold is cut, and the addresses that are left are the
// client's to connect to (#5744). Every reply with an address in it passes here before it is sent, which waits until opened, unless
// it is nil, is closed.
func (g *gateway) replying(client netip.Addr, udp bool, wire, reply []byte) (_ []byte, opened <-chan struct{}) {
	if udp {
		reply = decider.FitUDP(wire, reply)
	}
	if g.pinholes != nil && reply != nil {
		opened = g.pinholes(client, reply)
	}
	return reply, opened
}

// ready is replying's reply once it can be sent.
func (g *gateway) ready(client netip.Addr, udp bool, wire, reply []byte) []byte {
	reply, opened := g.replying(client, udp, wire, reply)
	if opened != nil {
		<-opened
	}
	return reply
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
		cfg := *c
		cfg.Has = func(name string) bool {
			return g.records.Load().Above(name) || g.names != nil && strings.HasSuffix("."+g.names.key, "."+name+".")
		}
		r = forward.New(cfg, probe, notify, g.logf)
	}
	if old := g.router.Swap(r); old != nil {
		old.Close()
	}
}

// resolve asks the decider and serves its FORWARDs through fwd. nil means the decider dropped the query. The reply is ready to send.
func (g *gateway) resolve(ctx context.Context, client, listener netip.Addr, transport clientTransport, wire []byte, fwd forwarder) []byte {
	reply, late := g.decided(ctx, g.decide, client, listener, transport, wire, fwd)
	if reply == nil || late {
		return reply
	}
	return g.ready(client, transport == clientUDP, wire, reply)
}

// decided is what decide, the decider's Resolve or a trace of it, answers through fwd. A query whose 2 x timeout + grace has run out by
// the time it returns, or that its caller ended, gets SERVFAIL; late says so.
func (g *gateway) decided(ctx context.Context, decide decideFunc, client, listener netip.Addr, transport clientTransport, wire []byte, fwd forwarder) (reply []byte, late bool) {
	ctx, cancel := context.WithTimeout(ctx, 2*g.timeout+g.grace)
	defer cancel()
	local, label := g.listenerNames(listener)
	answer := g.decideSafely(decide, wire, addrKey(client).String(), func(w []byte) []byte { return fwd(ctx, w) }, transportNames[transport], local, label)
	if answer == nil { // a DROP stays no reply, however late
		return nil, false
	}
	if ctx.Err() != nil {
		return buildServfail(wire), true
	}
	return answer, false
}

// listenerNames is the address and the interface that a query which reached listener is logged and counted under.
func (g *gateway) listenerNames(listener netip.Addr) (ip, label string) {
	if listener = addrKey(listener); !listener.IsValid() || listener.IsUnspecified() {
		return "", ""
	}
	if table := g.listenerInterfaces.Load(); table != nil {
		label = (*table)[listener]
	}
	return listener.String(), label
}

// deciderFailureLogInterval is the least time between two lines about a failed decider call: the Python decider's
// FAILURE_LOG_INTERVAL, so a decider that fails on every query does not fill the log.
const deciderFailureLogInterval = 30 * time.Second

// decideSafely is decide that a panic of the decider cannot take the process down through: as an exception of the
// Python decider was, the query is answered SERVFAIL and the panic value is logged, at most once per deciderFailureLogInterval.
func (g *gateway) decideSafely(decide decideFunc, wire []byte, clientIP string, fwd func([]byte) []byte, transport, listenerIP, listenerInterface string) (answer []byte) {
	prevFault := debug.SetPanicOnFault(true)
	defer debug.SetPanicOnFault(prevFault)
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
	return decide(wire, clientIP, fwd, transport, listenerIP, listenerInterface)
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
