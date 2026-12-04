package forward

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DomainRoute sends the names at and under Domain to its own servers (a DNS Resolver domain override).
type DomainRoute struct {
	Domain  string // lower case, no trailing dot
	Servers []Server
}

// Config is what pfB-DNS forwards to, as Core derives it from the settings and the platform. The zero value forwards nothing
// itself: every query goes to Unbound.
type Config struct {
	Unbound   bool     // the default route is Unbound (Unbound mode): Fallback serves while it does not answer
	Servers   []Server // Standalone: the default route's servers, tried in order
	Fallback  []Server // Unbound mode: what serves while Unbound does not answer, in order
	Domains   []DomainRoute
	Bootstrap []netip.AddrPort // plain DNS servers that resolve a server named by host only (its A and AAAA)
	CacheMax  time.Duration    // a cached reply's longest lifetime; 0 caches nothing
	CacheSize int              // the most replies cached; 0 caches nothing
	Timeout   time.Duration    // per upstream exchange; 0 is 5 s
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

// Router answers what the decider forwards: per-domain routes first, then the default route (Unbound, with the fallback while
// it does not answer, or the servers), each server tried in order with health, a forwarded route's replies cached.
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
		rt.upstreams = append(rt.upstreams, &upstream{s: s, r: r, clients: map[netip.Addr]client{}})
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
	for _, rt := range append([]*route{r.def, r.fallback}, r.domains...) {
		for _, u := range rt.upstreams {
			u.close()
		}
	}
}

// ClearCache empties the reply cache.
func (r *Router) ClearCache() {
	if r != nil && r.cache != nil {
		r.cache.clear()
	}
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
		if reply := unbound(ctx, wire); reply != nil {
			r.unboundMisses.Store(0)
			return reply
		}
		if ctx.Err() != nil {
			return nil
		}
		if r.unboundMisses.Add(1) >= unboundDownAfter && !r.probeAnswers(ctx) && ctx.Err() == nil {
			r.fallBack()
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

// ask answers wire on rt: from the cache, else from its servers (and cached), without the client's subnet.
func (r *Router) ask(ctx context.Context, rt *route, wire []byte) []byte {
	wire = withoutECS(wire)
	key, keyed := keyOf(wire, rt.id)
	if keyed && r.cache != nil {
		if hit := r.cache.get(key, wire); hit != nil {
			return hit
		}
	}
	reply := rt.exchange(ctx, wire)
	if reply != nil && keyed && r.cache != nil {
		r.cache.put(key, reply)
	}
	return reply
}

// optECS is EDNS Client Subnet's option code (RFC 7871).
const optECS = 8

// withoutECS is wire without its EDNS Client Subnet option: the cache key does not hold it, and a forwarded query does not
// tell a public resolver the client's subnet.
func withoutECS(wire []byte) []byte {
	var m dnsmessage.Message
	if len(wire) < 12 || binary.BigEndian.Uint16(wire[10:12]) == 0 || m.Unpack(wire) != nil {
		return wire
	}
	for _, rr := range m.Additionals {
		opt, ok := rr.Body.(*dnsmessage.OPTResource)
		if !ok || !slices.ContainsFunc(opt.Options, func(o dnsmessage.Option) bool { return o.Code == optECS }) {
			continue
		}
		opt.Options = slices.DeleteFunc(opt.Options, func(o dnsmessage.Option) bool { return o.Code == optECS })
		if out, err := m.Pack(); err == nil {
			return out
		}
	}
	return wire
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
	var last []byte
	for _, u := range append(order, resting...) {
		if ctx.Err() != nil {
			break
		}
		reply := u.exchange(ctx, wire)
		if reply == nil {
			continue
		}
		if rcode := reply[3] & 0x0f; rcode == byte(dnsmessage.RCodeServerFailure) || rcode == byte(dnsmessage.RCodeRefused) ||
			reply[2]&0x02 != 0 || binary.BigEndian.Uint16(reply[4:6]) == 0 {
			last = reply
			continue
		}
		return reply
	}
	return last
}

// upstream is one server, its clients per address, its bootstrap addresses and its health.
type upstream struct {
	s Server
	r *Router

	mu         sync.Mutex
	clients    map[netip.Addr]client
	addrs      []netip.Addr
	addrsUntil time.Time
	failures   int
	downUntil  time.Time
}

func (u *upstream) healthy() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return !u.r.now().Before(u.downUntil)
}

func (u *upstream) exchange(ctx context.Context, wire []byte) []byte {
	for _, a := range u.addresses(ctx) {
		c := u.client(a)
		if c == nil {
			return nil
		}
		reply, err := c.exchange(ctx, wire)
		if err == nil {
			u.mark(true)
			return reply
		}
		if ctx.Err() != nil {
			return nil
		}
	}
	u.mark(false)
	return nil
}

func (u *upstream) mark(ok bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if ok {
		u.failures = 0
		return
	}
	if u.failures++; u.failures >= 2 {
		u.downUntil = u.r.now().Add(downFor)
	}
}

// client is a's client; nil once the router closed (Close closes the clients under u.mu after it marks the router closed).
func (u *upstream) client(a netip.Addr) client {
	u.mu.Lock()
	defer u.mu.Unlock()
	c := u.clients[a]
	if c == nil {
		if u.r.closed.Load() {
			return nil
		}
		c = u.r.dial(u.s, a, u.r.cfg.Timeout, u.r.tls)
		u.clients[a] = c
	}
	return c
}

func (u *upstream) close() {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, c := range u.clients {
		c.close()
	}
	u.clients = map[netip.Addr]client{}
}

// addresses is the server's address, or its host's addresses from the bootstrap (kept for their TTL, between a minute and an hour).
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
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(addrs) > 0 {
		u.addrs, u.addrsUntil = addrs, u.r.now().Add(min(max(ttl, bootstrapMin), bootstrapMax))
	} else if u.addrs == nil {
		u.r.logf("pfB-DNS: %s could not be resolved through the bootstrap servers", u.s.Host)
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
				default:
					continue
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
