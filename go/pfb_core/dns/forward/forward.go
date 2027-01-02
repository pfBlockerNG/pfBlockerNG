package forward

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider/dnswire"
)

// DomainRoute sends the names at and under Domain to its own servers (a DNS Resolver domain override).
type DomainRoute struct {
	Domain  string // lower case, no trailing dot
	Servers []Server
}

// Config is what pfB-DNS forwards to, as Core derives it from the settings and the platform. The zero value forwards nothing
// itself: every query goes to Unbound.
type Config struct {
	Unbound  bool     // the default route is Unbound (Unbound mode): Fallback, if any, serves while it counts as down
	Servers  []Server // Standalone: the default route's servers, tried in order
	Fallback []Server // Unbound mode: what serves while Unbound counts as down, in order
	Domains  []DomainRoute
	// LocalDomain is the system's domain when the platform keeps it to its network: a name of it that nobody has is not forwarded (#4357).
	// Lower case, no trailing dot; "": none
	LocalDomain string
	// Has is whether the gateway itself answers name (lower case, no trailing dot) or one below it, so name exists; nil: it answers none.
	Has               func(name string) bool `json:"-"`
	Bootstrap         []netip.AddrPort       // plain DNS servers that resolve a server named by host only (its A and AAAA)
	CacheMax          time.Duration          // a cached reply's longest lifetime; 0 caches nothing
	CacheSize         int                    // the most replies cached; 0 caches nothing
	SecondServerDelay time.Duration          // 0 asks servers one at a time
	Timeout           time.Duration          // per upstream exchange; 0 is 5 s
}

// Seams are a test's: the clock of the cache and the health, and the TLS roots. The zero value is production.
type Seams struct {
	Clock      Clock
	TLS        *tls.Config
	ProbeEvery time.Duration // zero is probeEvery
}

const (
	unboundDownAfter = 3                // consecutive queries Unbound did not answer before its probe decides whether pfB-DNS falls back
	probeEvery       = 5 * time.Second  // while fallen back, Unbound is asked this often
	downFor          = 30 * time.Second // a server that failed twice in a row is tried after the others for this long
	bootstrapMin     = time.Minute
	bootstrapMax     = time.Hour
)

// Router answers what the decider forwards: per-domain routes first, then the default route (Unbound, with the fallback, if any,
// while it counts as down, or the servers), each server tried in order with health, a forwarded route's replies cached. A name that no
// server may see it answers itself (ownAnswer).
type Router struct {
	cfg      Config
	cache    *cache
	def      *route
	fallback *route
	domains  []*route // longest domain first
	probe    func(ctx context.Context, wire []byte) []byte
	notify   func(text string)
	logf     func(format string, args ...any)
	now      func() time.Time
	tls      *tls.Config
	every    time.Duration
	dial     func(s Server, a netip.Addr, timeout time.Duration, conf *tls.Config) client // newClient; a test's fake

	unboundMisses atomic.Int32
	down          atomic.Bool
	closed        atomic.Bool // no upstream client is made, nor fallback started, after Close
	fallMu        sync.Mutex  // orders a fallback against Close: one that starts after Close would file a notice nothing closes
	ctx           context.Context
	cancel        context.CancelFunc
	probing       sync.WaitGroup

	secondServers secondServerBudget

	hop *Hop // of a trace's router: where its exchange went; nil: nobody asks
}

// New is the Router of cfg; probe asks Unbound one query (nil reply: no answer), notify tells the user of a fallback and of the
// return to Unbound. nil when cfg forwards nothing itself.
func New(cfg Config, probe func(context.Context, []byte) []byte, notify func(string), logf func(string, ...any)) *Router {
	return NewWith(cfg, probe, notify, logf, Seams{})
}

// NewWith is New with a test's seams.
func NewWith(cfg Config, probe func(context.Context, []byte) []byte, notify func(string), logf func(string, ...any), s Seams) *Router {
	if !cfg.Unbound && len(cfg.Servers) == 0 && len(cfg.Domains) == 0 {
		return nil
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	r := &Router{cfg: cfg, probe: probe, notify: notify, logf: logf, now: time.Now, tls: s.TLS, every: s.ProbeEvery, dial: newClient}
	if r.every == 0 {
		r.every = probeEvery
	}
	if s.Clock != nil {
		r.now = func() time.Time { return time.Unix(0, s.Clock.NowNano()) }
	}
	if r.tls == nil {
		r.tls = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	r.cache = newCache(cfg.CacheSize, cfg.CacheMax, s.Clock)
	r.def = r.route("default", cfg.Servers)
	r.fallback = r.route("fallback", cfg.Fallback)
	for _, d := range cfg.Domains {
		rt := r.route("domain:"+d.Domain, d.Servers)
		rt.domain = d.Domain
		r.domains = append(r.domains, rt)
	}
	slices.SortStableFunc(r.domains, func(a, b *route) int { return len(b.domain) - len(a.domain) })
	r.ctx, r.cancel = context.WithCancel(context.Background())
	return r
}

func (r *Router) route(id string, servers []Server) *route {
	rt := &route{id: id}
	for _, s := range servers {
		rt.upstreams = append(rt.upstreams, &upstream{s: s, r: r, clients: map[endpointKey]client{}})
	}
	return rt
}

// Close ends the probe, closes the fallback notice and closes every upstream connection.
func (r *Router) Close() {
	if r == nil {
		return
	}
	r.fallMu.Lock()
	r.closed.Store(true)
	r.fallMu.Unlock()
	r.cancel()
	r.probing.Wait()
	if r.down.Load() && r.notify != nil {
		r.notify("")
	}
	for _, rt := range r.routes() {
		for _, u := range rt.upstreams {
			u.close()
		}
	}
}

func (r *Router) routes() []*route { return append([]*route{r.def, r.fallback}, r.domains...) }

// ClearCache empties the reply cache.
func (r *Router) ClearCache() {
	if r != nil && r.cache != nil {
		r.cache.clear()
	}
}

// CacheStats is the reply cache's occupancy and configured capacity; zero when caching is off or the router is nil.
func (r *Router) CacheStats() CacheStats {
	if r == nil || r.cache == nil {
		return CacheStats{}
	}
	return r.cache.stats()
}

// Exchange answers wire: unbound asks Unbound (nil: it did not answer). nil is no answer at all (the caller answers SERVFAIL).
func (r *Router) Exchange(ctx context.Context, wire []byte, unbound func(context.Context, []byte) []byte) []byte {
	name := questionName(wire)
	for _, d := range r.domains {
		if name == d.domain || strings.HasSuffix(name, "."+d.domain) {
			return r.ask(ctx, d, wire)
		}
	}
	if !r.cfg.Unbound {
		return r.ask(ctx, r.def, wire)
	}
	if !r.down.Load() {
		reply := unbound(ctx, wire)
		r.saw("unbound", unboundAsked(reply))
		if reply != nil {
			r.unboundMisses.Store(0)
			return reply
		}
		if ctx.Err() != nil || len(r.cfg.Fallback) == 0 {
			return nil
		}
		if r.unboundMisses.Add(1) >= unboundDownAfter && !r.probeAnswers(ctx) && ctx.Err() == nil {
			r.fallBack()
		}
		if !r.down.Load() {
			return nil // slow names are not told to the fallback's servers (#6532)
		}
	}
	return r.ask(ctx, r.fallback, wire)
}

// Unbound is whether the default route is Unbound and Unbound answers (no fallback in effect).
func (r *Router) Unbound() bool { return r != nil && r.cfg.Unbound && !r.down.Load() }

// probeAnswers is whether Unbound answers its probe now: queries it missed were slow names, not Unbound down.
func (r *Router) probeAnswers(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	if r.probe(ctx, probeQuery()) == nil {
		return false
	}
	r.unboundMisses.Store(0)
	return true
}

// fallBack, unless the fallback is in effect or the router closed, tells the user and asks Unbound every probeEvery until it answers again.
func (r *Router) fallBack() {
	r.fallMu.Lock()
	defer r.fallMu.Unlock()
	if r.closed.Load() || !r.down.CompareAndSwap(false, true) {
		return
	}
	names := make([]string, 0, len(r.cfg.Fallback))
	for _, s := range r.cfg.Fallback {
		names = append(names, s.String())
	}
	text := "pfB-DNS: Unbound does not answer, so pfB-DNS forwards to its fallback servers (" + strings.Join(names, ", ") +
		") until Unbound answers again."
	r.logf("%s", text)
	if r.notify != nil {
		r.notify(text)
	}
	r.probing.Add(1)
	go func() {
		defer r.probing.Done()
		t := time.NewTicker(r.every)
		defer t.Stop()
		q := probeQuery()
		for {
			select {
			case <-r.ctx.Done():
				return
			case <-t.C:
			}
			ctx, cancel := context.WithTimeout(r.ctx, r.cfg.Timeout)
			reply := r.probe(ctx, q)
			cancel()
			if reply != nil {
				r.unboundMisses.Store(0)
				r.down.Store(false)
				r.logf("pfB-DNS: Unbound answers again; forwarding to it")
				if r.notify != nil {
					r.notify("")
				}
				return
			}
		}
	}()
}

// probeQuery is the question Unbound is probed with: the root's NS, which it answers from its hints.
func probeQuery() []byte {
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: uint16(rand.IntN(65536)), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET}}}
	wire, _ := m.Pack()
	return wire
}

// ask answers wire on rt: from the cache, else from its servers (and cached), with an OPT record of its own to each side. A query that only
// Unbound may be sent is refused, and a name that no server may see gets its own answer, unless a domain override has it.
func (r *Router) ask(ctx context.Context, rt *route, wire []byte) []byte {
	if reply, refused := Refuse(wire); refused {
		return reply
	}
	if rt.domain == "" {
		if reply, own := r.ownAnswer(wire); own {
			if r.hop != nil {
				r.hop.Route = "local"
			}
			return reply
		}
	}
	query := wire
	wire = hopEDNS(wire)
	key, keyed := keyOf(wire, rt.id)
	if keyed && r.cache != nil {
		key.clears = r.cache.clears.Load()
		if hit := r.cache.get(key, wire); hit != nil {
			if r.hop != nil {
				r.hop.Route, r.hop.Cached = rt.id, true
			}
			return forClient(query, hit)
		}
	}
	reply := rt.exchange(ctx, wire)
	if reply != nil && keyed && r.cache != nil {
		r.cache.put(key, reply)
	}
	return forClient(query, reply)
}

// Refuse is whether a server other than Unbound must not see the query, and the error reply to it: DNSBL did not decide it
// (dnswire.ParseQuery), it asks for a zone transfer, which Unbound refuses, or the forwarder cannot match a reply to its question or
// read its EDNS options.
func Refuse(wire []byte) (reply []byte, refused bool) {
	const ixfr, axfr = 251, 252
	q, rcode, err := dnswire.ParseQuery(wire)
	switch {
	case err != nil:
		rcode = dnswire.RCODE_FORMERR
	case len(q.Questions) == 1 && (q.Questions[0].Qtype == axfr || q.Questions[0].Qtype == ixfr):
		rcode = dnswire.RCODE_REFUSED // before its EDNS version, as Unbound does
	case rcode != 0:
	case questionEnd(wire) == 0 || !optionsWhole(q):
		rcode = dnswire.RCODE_FORMERR
	default:
		return nil, false
	}
	reply, _ = dnswire.Encode(replyTo(q, rcode)) // what was parsed encodes; no reply would be a SERVFAIL
	return reply, true
}

// replyTo is the reply to q with rcode and no record, but an OPT when q has one.
func replyTo(q *dnswire.Message, rcode int) *dnswire.Message {
	m := &dnswire.Message{ID: q.ID, Flags: dnswire.QR | dnswire.RA | q.Flags&(dnswire.RD|dnswire.CD|dnswire.OPCODE_MASK) | uint16(rcode&0xF), Questions: q.Questions}
	for _, rr := range q.Additional {
		if rr.Rtype == dnswire.TYPE_OPT {
			opt := dnswire.MakeOpt(dnswire.EDNS_UDP_SIZE, rr.TTL&0x8000 != 0, nil)
			opt.TTL |= uint32(rcode>>4) << 24
			m.Additional = []dnswire.RR{opt}
		}
	}
	return m
}

// optionsWhole is whether the EDNS options of q, if any, end where their record does.
func optionsWhole(q *dnswire.Message) bool {
	for _, rr := range q.Additional {
		data := rr.Rdata
		for len(data) >= 4 && len(data)-4 >= int(binary.BigEndian.Uint16(data[2:])) {
			data = data[4+int(binary.BigEndian.Uint16(data[2:])):]
		}
		if len(data) != 0 {
			return false
		}
	}
	return true
}

// hopEDNS is wire as a server may see it: with an OPT record of pfB-DNS in place of the client's, if any, because EDNS is between two
// neighbours (RFC 6891 1 and 6.1.1). By the client's size a server would send replies that arrive in fragments, or cut (#6544), and
// without a record none over 512 bytes. From the client's options a server would learn its subnet (RFC 7871), and send its cookie
// (RFC 7873) back in a reply that the cache gives to every client. Of its flags only DO goes on: the cache keeps replies apart by it.
func hopEDNS(wire []byte) []byte {
	do := byte(0)
	if o, _ := findOPT(wire); o.start != 0 {
		do = wire[o.data-4] & doBit
	}
	out := addOPT(wire[:questionEnd(wire)], do) // Refuse() lets no record but the OPT through
	binary.BigEndian.PutUint16(out[10:], 1)
	return out
}

// knowsNoEDNS is whether reply is what a server that does not know EDNS says to a query with an OPT record (RFC 6891 7).
func knowsNoEDNS(reply []byte) bool {
	rcode := reply[3] & 0x0f
	o, _ := findOPT(reply)
	return (rcode == dnswire.RCODE_FORMERR || rcode == dnswire.RCODE_NOTIMP) && o.start == 0
}

// questionName is wire's question name, ASCII lower case, without the trailing dot; "" when there is none.
func questionName(wire []byte) string {
	n := questionEnd(wire)
	if n == 0 {
		return ""
	}
	var b strings.Builder
	for i := 12; i < n-4 && wire[i] != 0; i += 1 + int(wire[i]) {
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.WriteString(foldASCII(wire[i+1 : i+1+int(wire[i])]))
	}
	return b.String()
}

// route is one route's servers.
type route struct {
	id        string
	domain    string
	upstreams []*upstream
	ema       routeEMA
}

// exchange asks the servers in order, healthy ones first; a SERVFAIL, a REFUSED, a truncated reply or one with no question (plain
// UDP's bare errors) is kept only when no server answers better.
func (rt *route) exchange(ctx context.Context, wire []byte) []byte {
	order := make([]*upstream, 0, len(rt.upstreams))
	var resting []*upstream
	for _, u := range rt.upstreams {
		if u.healthy() {
			order = append(order, u)
		} else {
			resting = append(resting, u)
		}
	}
	order = append(order, resting...)
	var last []byte
	var lastServer *upstream
	raced := false
	for len(order) > 0 && ctx.Err() == nil {
		u := order[0]
		if !raced && len(order) > 1 && u.r.cfg.SecondServerDelay > 0 && order[1].healthy() &&
			(!u.s.Transport.Encrypted() || order[1].s.Transport.Encrypted()) {
			group := rt.askFirstTwo(ctx, wire, order[:2])
			raced = group.started == 2
			if group.selected >= 0 {
				if raced {
					rt.recordSecondServerResult(order[group.selected])
				}
				return group.replies[group.selected].wire
			}
			for i, answer := range group.replies[:group.started] {
				if answer.wire != nil {
					last, lastServer = answer.wire, order[i]
				}
			}
			order = order[group.started:]
			continue
		}
		order = order[1:]
		start := time.Now()
		reply := u.exchange(ctx, wire)
		if u.r.hop != nil {
			u.r.saw(rt.id, u.asked(reply))
		}
		if reply == nil {
			continue
		}
		if !usableReply(reply) {
			last, lastServer = reply, u
			continue
		}
		rt.ema.observe(time.Since(start))
		if raced {
			rt.recordSecondServerResult(u)
		}
		return reply
	}
	if raced && lastServer != nil {
		rt.recordSecondServerResult(lastServer)
	}
	return last
}

func usableReply(reply []byte) bool {
	if reply == nil {
		return false
	}
	rcode := reply[3] & 0x0f
	return rcode != byte(dnsmessage.RCodeServerFailure) && rcode != byte(dnsmessage.RCodeRefused) &&
		reply[2]&0x02 == 0 && binary.BigEndian.Uint16(reply[4:6]) != 0
}

// endpointKey is one of a server's clients: an address over a transport.
type endpointKey struct {
	a netip.Addr
	t Transport
}

// upstream is one server, its clients, its bootstrap addresses, the transport it keeps (#4410), its health and its last error.
type upstream struct {
	s Server
	r *Router

	trailing atomic.Bool // at most one background health check in flight after a hedged second server wins

	mu          sync.Mutex
	clients     map[endpointKey]client
	addrs       []netip.Addr
	addrsUntil  time.Time
	kept        Transport // the transport that last answered; "" until one did, and again once it failed
	next        int       // while none is kept: where in the order the search goes on, so that a query cut short does not restart it
	search      uint64    // the search under way: a new one begins when a transport is kept or lost, or every transport failed
	failures    int
	downUntil   time.Time
	lastErr     string
	lastErrTime time.Time
}

var errClosed = errors.New("the router closed")

func (u *upstream) healthy() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return !u.r.now().Before(u.downUntil)
}

// exchange asks the server over the transport it keeps, else over its transports in order: one that fails sends the query on down
// the order, and the first that answers is kept. A query whose deadline runs out during a transport counts it as failed, and the
// next query goes on after it; a query its caller gives up on records nothing. A server named by host is resolved once for the
// query, whatever transports it tries.
func (u *upstream) exchange(ctx context.Context, wire []byte) []byte {
	order := u.s.Transport.order()
	u.mu.Lock()
	kept, search, try := u.kept, u.search, order[min(u.next, len(order)-1):]
	if kept != "" {
		try = append([]Transport{kept}, slices.DeleteFunc(slices.Clone(order), func(t Transport) bool { return t == kept })...)
	}
	u.mu.Unlock()
	addrs := u.endpoints(ctx)
	for _, t := range try {
		if ctx.Err() != nil { // the deadline ran out before t was tried
			return nil
		}
		reply, err := u.ask(ctx, t, addrs, wire)
		if err == nil {
			u.mark(search, t, nil, 0)
			return reply
		}
		if errors.Is(err, errClosed) || errors.Is(context.Cause(ctx), context.Canceled) {
			return nil
		}
		if errors.Is(err, context.Canceled) && ctx.Err() != nil {
			err = context.Cause(ctx)
		}
		search = u.mark(search, t, fmt.Errorf("%s: %w", t, err), slices.Index(order, t)+1)
	}
	u.fail(search)
	return nil
}

// ask asks the server over t, at each of addrs in turn: over an encrypted t with a padded query, so that its length does not tell
// which name it asks for (#6303). A plain server that does not know EDNS is asked again without the OPT record; an encrypted one is not,
// because the padding is in it.
// shortcut: nothing is remembered of such a server, so each query to it goes twice, until one is found in use
func (u *upstream) ask(ctx context.Context, t Transport, addrs []netip.Addr, wire []byte) ([]byte, error) {
	err := errors.New("no address: the bootstrap servers did not resolve the server's name")
	sent := wire
	if t.Encrypted() {
		sent = Pad(wire, queryBlock)
	}
	for _, a := range addrs {
		c := u.client(a, t)
		if c == nil {
			return nil, errClosed
		}
		var reply []byte
		reply, err = c.exchange(ctx, sent)
		if err == nil && t.Encrypted() {
			reply = unpadded(reply)
		}
		if err == nil && !t.Encrypted() && knowsNoEDNS(reply) {
			reply, err = c.exchange(ctx, withoutOPT(bytes.Clone(wire)))
		}
		if err == nil || ctx.Err() != nil {
			return reply, err
		}
	}
	return nil, err
}

// mark records, for a query in search, that the server answered over t (err nil), which keeps t unless another is kept, or that t
// failed with err; it returns the search the query goes on in. The kept transport failing starts the search again from the top;
// while none is kept, the search goes on at next, never back (another query may be further). A failure from a search that has
// since ended moves nothing.
func (u *upstream) mark(search uint64, t Transport, err error, next int) uint64 {
	u.mu.Lock()
	defer u.mu.Unlock()
	if err == nil {
		if u.kept == "" { // another query's late answer over another transport leaves the one kept in place
			u.kept, u.next = t, 0
			u.search++
		}
		u.failures = 0
		return u.search
	}
	u.lastErr, u.lastErrTime = err.Error(), u.r.now()
	if search != u.search {
		return search
	}
	if u.kept == t { // the search starts again from the top: next is 0 while a transport is kept
		u.kept = ""
		u.search++
	} else {
		u.next = max(u.next, next)
	}
	return u.search
}

// fail records that no transport answered in search: a server that failed twice in a row rests for downFor. A search that has since
// ended (a transport was kept, or another query failed every transport) fails nothing.
func (u *upstream) fail(search uint64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if search != u.search {
		return
	}
	u.next = 0
	u.search++
	if u.failures++; u.failures >= 2 {
		u.downUntil = u.r.now().Add(downFor)
	}
}

// client is the client of a over t; nil once the router closed (Close closes the clients under u.mu after it marks the router closed).
func (u *upstream) client(a netip.Addr, t Transport) client {
	u.mu.Lock()
	defer u.mu.Unlock()
	k := endpointKey{a, t}
	c := u.clients[k]
	if c == nil {
		if u.r.closed.Load() {
			return nil
		}
		if t == ODoH {
			c = newODoH(u)
		} else {
			s := u.s
			s.Transport = t
			c = u.r.dial(s, a, u.r.cfg.Timeout, u.r.tls)
		}
		u.clients[k] = c
	}
	return c
}

func (u *upstream) close() {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, c := range u.clients {
		c.close()
	}
	u.clients = map[endpointKey]client{}
}

// endpoints gives ODoH one client for the pair. That client resolves the two HTTPS endpoints when dialing.
func (u *upstream) endpoints(ctx context.Context) []netip.Addr {
	if u.s.Transport == ODoH {
		return []netip.Addr{{}}
	}
	return u.addresses(ctx)
}

// addresses is the server's address, or its host's addresses from the bootstrap (kept for their TTL, between a minute and an hour, and a
// minute more each time that the bootstrap fails).
func (u *upstream) addresses(ctx context.Context) []netip.Addr {
	if u.s.Addr.Addr().IsValid() {
		return []netip.Addr{u.s.Addr.Addr()}
	}
	u.mu.Lock()
	if u.addrs != nil && u.r.now().Before(u.addrsUntil) {
		defer u.mu.Unlock()
		return u.addrs
	}
	u.mu.Unlock()
	addrs, ttl := u.r.bootstrap(ctx, u.s.Host)
	if errors.Is(ctx.Err(), context.Canceled) {
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(addrs) > 0 {
		u.addrs, u.addrsUntil = addrs, u.r.now().Add(min(max(ttl, bootstrapMin), bootstrapMax))
	} else if u.addrs == nil {
		u.r.logf("pfB-DNS: %s could not be resolved through the bootstrap servers", u.s.Host)
	} else {
		u.addrsUntil = u.r.now().Add(bootstrapMin) // the old addresses may still work, and silent bootstrap servers cost a query its time
	}
	return u.addrs
}

// bootstrap resolves host's A and AAAA through the bootstrap servers, in plain DNS: the first server that answers.
func (r *Router) bootstrap(ctx context.Context, host string) ([]netip.Addr, time.Duration) {
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return nil, 0
	}
	for _, at := range r.cfg.Bootstrap {
		var addrs []netip.Addr
		ttl := bootstrapMax
		for _, qt := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			if ctx.Err() != nil {
				return addrs, ttl
			}
			m := dnsmessage.Message{Header: dnsmessage.Header{ID: uint16(rand.IntN(65536)), RecursionDesired: true},
				Questions: []dnsmessage.Question{{Name: name, Type: qt, Class: dnsmessage.ClassINET}}}
			wire, _ := m.Pack()
			c := newClient(Server{Transport: UDP, Addr: at}, at.Addr(), r.cfg.Timeout, r.tls)
			reply, err := c.exchange(ctx, wire)
			c.close()
			var got dnsmessage.Message
			if err != nil || got.Unpack(reply) != nil {
				continue
			}
			for _, rr := range got.Answers {
				switch b := rr.Body.(type) {
				case *dnsmessage.AResource:
					addrs = append(addrs, netip.AddrFrom4(b.A))
				case *dnsmessage.AAAAResource:
					addrs = append(addrs, netip.AddrFrom16(b.AAAA))
				}
				ttl = min(ttl, time.Duration(rr.Header.TTL)*time.Second)
			}
		}
		if len(addrs) > 0 {
			return addrs, ttl
		}
	}
	return nil, 0
}

// ServerState is one upstream server as the DNS page shows it (#4410).
type ServerState struct {
	Server      string    `json:"server"`
	Addresses   []string  `json:"addresses,omitempty"` // a server named by host: the addresses the bootstrap resolved
	Transport   Transport `json:"transport,omitempty"` // the transport it keeps; none until one answered
	Up          bool      `json:"up"`
	DownUntil   time.Time `json:"downUntil,omitzero"` // while not up: when it is tried first again
	LastError   string    `json:"lastError,omitempty"`
	LastErrorAt time.Time `json:"lastErrorAt,omitzero"`
}

// RouteState is one route's servers: "default" (Standalone), "fallback" (Unbound mode, when it has one) or "domain:" and the domain.
type RouteState struct {
	Route   string        `json:"route"`
	Servers []ServerState `json:"servers"`
}

// State is every upstream's state, and in Unbound mode whether the fallback serves.
type State struct {
	SecondServerDelayMs int64        `json:"secondServerDelayMs,omitempty"`
	Unbound             bool         `json:"unbound"`
	FallbackActive      bool         `json:"fallbackActive"`
	Routes              []RouteState `json:"routes"`
}

// State is the router's upstreams as they stand.
func (r *Router) State() State {
	st := State{SecondServerDelayMs: r.cfg.SecondServerDelay.Milliseconds(), Unbound: r.cfg.Unbound, FallbackActive: r.down.Load(), Routes: []RouteState{}}
	var routes []*route
	switch {
	case !r.cfg.Unbound:
		routes = []*route{r.def}
	case len(r.cfg.Fallback) > 0:
		routes = []*route{r.fallback}
	}
	for _, rt := range append(routes, r.domains...) {
		rs := RouteState{Route: rt.id, Servers: []ServerState{}}
		for _, u := range rt.upstreams {
			rs.Servers = append(rs.Servers, u.state())
		}
		st.Routes = append(st.Routes, rs)
	}
	return st
}

func (u *upstream) state() ServerState {
	u.mu.Lock()
	defer u.mu.Unlock()
	s := ServerState{Server: u.s.String(), Transport: u.kept, Up: !u.r.now().Before(u.downUntil), LastError: u.lastErr,
		LastErrorAt: u.lastErrTime}
	if !s.Up {
		s.DownUntil = u.downUntil
	}
	if !u.s.Addr.Addr().IsValid() {
		for _, a := range u.addrs {
			s.Addresses = append(s.Addresses, a.String())
		}
	}
	return s
}
