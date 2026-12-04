package dns

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Forwarding to upstream resolvers (#4298): a client per transport, upstreams tried in their transport order with a
// cooldown for a transport that failed, and routes (a default and domain overrides). Plaintext is used only where an
// upstream lists it.

// fwdTransport is one way of reaching a forwarding upstream.
type fwdTransport uint8

const (
	fwdPlain fwdTransport = iota // UDP, then TCP for an answer that is truncated or too long for a datagram
	fwdDoT
	fwdDoH2
	fwdDoH3
	fwdDoQ
)

func (t fwdTransport) defaultPort() uint16 {
	switch t {
	case fwdPlain:
		return 53
	case fwdDoT, fwdDoQ:
		return 853
	default:
		return 443
	}
}

var (
	errFwdNoReply    = errors.New("upstream gave no usable reply")
	errFwdHeaderless = errors.New("query has no DNS header")
)

// fwdServer is one configured upstream.
type fwdServer struct {
	host       string         // the TLS name and DoH authority; "" verifies the address itself
	addr       netip.Addr     // when invalid, host is resolved through the bootstrap servers
	port       uint16         // 0: the transport's default
	path       string         // DoH path; "": /dns-query
	transports []fwdTransport // in order of preference; plaintext only when listed
}

// fwdClock is the time cooldowns and attempt timeouts are measured by. A nil field is the wall clock.
type fwdClock struct {
	now       func() time.Time
	afterFunc func(time.Duration, func()) (stop func() bool)
}

func (c fwdClock) nowTime() time.Time {
	if c.now == nil {
		return time.Now()
	}
	return c.now()
}

func (c fwdClock) after(d time.Duration, f func()) (stop func() bool) {
	if c.afterFunc == nil {
		return time.AfterFunc(d, f).Stop
	}
	return c.afterFunc(d, f)
}

// fwdConfig is what every upstream of a set of routes shares.
type fwdConfig struct {
	timeout  time.Duration // per attempt on one transport of one upstream
	cooldown time.Duration // how long a failed transport of an upstream is passed over
	clock    fwdClock
	tls      *tls.Config // the base client config (roots); nil: the system's
	boot     *fwdBootstrap
}

// fwdExchanger sends one query (ID already set for its transport) and returns the reply that answers it.
type fwdExchanger interface {
	exchange(ctx context.Context, wire []byte) ([]byte, error)
	close()
}

// fwdChecked is reply when it answers query (udpReplyFor), and errFwdNoReply otherwise.
func fwdChecked(query, reply []byte) ([]byte, error) {
	var q upstreamQuestion
	ok := q.read(query)
	if reply == nil || !udpReplyFor(query, reply, &q, ok) {
		return nil, errFwdNoReply
	}
	return reply, nil
}

// fwdStreamClient is plain DNS (UDP, then TCP) or DoT (TCP only): the Unbound upstream's exchanges and TCP pool, without
// a PROXY header. ponytail: one query per connection, so concurrent queries open connections up to the gateway's
// in-flight caps; pipeline (RFC 7766 6.2.1.1) if upstreams push back.
type fwdStreamClient struct {
	u    *upstream
	pool *tcpPool
	udp  bool
}

func (c *fwdStreamClient) exchange(ctx context.Context, wire []byte) ([]byte, error) {
	if c.udp {
		return fwdChecked(wire, c.u.exchangeUDPThenPool(ctx, nil, c.pool, wire))
	}
	return fwdChecked(wire, c.pool.exchange(ctx, wire))
}

func (c *fwdStreamClient) close() { c.pool.close() }

func newFwdPlain(addr netip.AddrPort, timeout time.Duration) *fwdStreamClient {
	u := newUpstream(addr.String(), timeout)
	return &fwdStreamClient{u: u, pool: u.newPool(nil), udp: true}
}

func newFwdDoT(target fwdTarget, conf *tls.Config, timeout time.Duration) *fwdStreamClient {
	u := newUpstream("", timeout)
	u.dial = func(ctx context.Context) (net.Conn, error) {
		addr, err := target(ctx)
		if err != nil {
			return nil, err
		}
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: conf}
		return d.DialContext(ctx, "tcp", addr.String())
	}
	return &fwdStreamClient{u: u, pool: u.newPool(nil)}
}

// fwdDoQClient sends each query on a stream of its own over one QUIC connection, dialed again once it ends.
type fwdDoQClient struct {
	target fwdTarget
	tls    *tls.Config
	mu     sync.Mutex
	conn   *quic.Conn
}

// connection is the open connection, or a new one. ponytail: queries wait on one dial; per-query dials if that hurts.
func (c *fwdDoQClient) connection(ctx context.Context) (*quic.Conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil && c.conn.Context().Err() == nil {
		return c.conn, nil
	}
	addr, err := c.target(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := quic.DialAddr(ctx, addr.String(), c.tls, &quic.Config{MaxIdleTimeout: doqIdleTimeout})
	if err != nil {
		return nil, err
	}
	c.conn = conn
	return conn, nil
}

func (c *fwdDoQClient) exchange(ctx context.Context, wire []byte) ([]byte, error) {
	conn, err := c.connection(ctx)
	if err != nil {
		return nil, err
	}
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	cancel := func() { s.CancelRead(doqRequestCancelled); s.CancelWrite(doqRequestCancelled) }
	defer context.AfterFunc(ctx, cancel)()
	if _, err := s.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...)); err != nil {
		cancel()
		return nil, err
	}
	_ = s.Close() // RFC 9250 4.2: the query is the client's only message on its stream
	var size [2]byte
	if _, err := io.ReadFull(s, size[:]); err != nil {
		cancel()
		return nil, err
	}
	reply := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(s, reply); err != nil {
		cancel()
		return nil, err
	}
	s.CancelRead(doqNoError) // nothing may follow the reply
	return fwdChecked(wire, reply)
}

func (c *fwdDoQClient) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		_ = c.conn.CloseWithError(doqNoError, "")
		c.conn = nil
	}
}

// fwdDoHClient POSTs each query (RFC 8484 4.1) over HTTP/2 or HTTP/3, through a transport that keeps its connections.
type fwdDoHClient struct {
	url  string
	rt   http.RoundTripper
	stop func()
}

func newFwdDoH(t fwdTransport, authority string, port uint16, path string, target fwdTarget, conf *tls.Config) *fwdDoHClient {
	u := url.URL{Scheme: "https", Host: net.JoinHostPort(authority, strconv.Itoa(int(port))), Path: cmp.Or(path, dohPath)}
	if t == fwdDoH3 {
		tr := &http3.Transport{TLSClientConfig: conf, Dial: func(ctx context.Context, _ string, tlsConf *tls.Config, qc *quic.Config) (*quic.Conn, error) {
			addr, err := target(ctx)
			if err != nil {
				return nil, err
			}
			return quic.DialAddrEarly(ctx, addr.String(), tlsConf, qc)
		}}
		return &fwdDoHClient{url: u.String(), rt: tr, stop: func() { _ = tr.Close() }}
	}
	tr := &http.Transport{TLSClientConfig: conf, ForceAttemptHTTP2: true, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		addr, err := target(ctx)
		if err != nil {
			return nil, err
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr.String())
	}}
	return &fwdDoHClient{url: u.String(), rt: tr, stop: tr.CloseIdleConnections}
}

func (c *fwdDoHClient) exchange(ctx context.Context, wire []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", dohMediaType)
	req.Header.Set("Accept", dohMediaType)
	resp, err := c.rt.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); resp.StatusCode != http.StatusOK || mt != dohMediaType {
		return nil, fmt.Errorf("DoH upstream answered %s with %q", resp.Status, resp.Header.Get("Content-Type"))
	}
	reply, err := io.ReadAll(io.LimitReader(resp.Body, maxWire+1))
	if err != nil {
		return nil, err
	}
	if len(reply) > maxWire {
		return nil, errFwdNoReply
	}
	return fwdChecked(wire, reply)
}

func (c *fwdDoHClient) close() { c.stop() }

// fwdTarget is the address one transport of an upstream is reached at.
type fwdTarget func(ctx context.Context) (netip.AddrPort, error)

// fwdEndpoint is one transport of one upstream, passed over until downUntil (Unix nanoseconds; 0 while it works).
type fwdEndpoint struct {
	transport fwdTransport
	client    fwdExchanger
	downUntil atomic.Int64
}

// fwdRoute asks its endpoints in order: each upstream's transports in its order, then the next upstream.
type fwdRoute struct {
	cfg       *fwdConfig
	endpoints []*fwdEndpoint
}

func newFwdRoute(cfg *fwdConfig, servers []fwdServer) (*fwdRoute, error) {
	if len(servers) == 0 {
		return nil, errors.New("a forwarding route needs an upstream")
	}
	r := &fwdRoute{cfg: cfg}
	for _, s := range servers {
		if err := r.add(s); err != nil {
			r.close()
			return nil, err
		}
	}
	return r, nil
}

// add appends an endpoint for each transport of s, refusing an upstream that could not be reached.
func (r *fwdRoute) add(s fwdServer) error {
	name := cmp.Or(s.host, s.addr.String())
	if len(s.transports) == 0 {
		return fmt.Errorf("upstream %s has no transport", name)
	}
	resolve := func(context.Context) (netip.Addr, error) { return s.addr, nil }
	if !s.addr.IsValid() {
		if s.host == "" {
			return errors.New("an upstream needs an address or a name")
		}
		if r.cfg.boot == nil {
			return fmt.Errorf("upstream %s is a name, and there are no bootstrap servers to resolve it", s.host)
		}
		resolve = func(ctx context.Context) (netip.Addr, error) { return r.cfg.boot.lookup(ctx, s.host) }
	}
	conf := &tls.Config{}
	if r.cfg.tls != nil {
		conf = r.cfg.tls.Clone()
	}
	conf.ServerName, conf.MinVersion = name, tls.VersionTLS12
	for _, t := range s.transports {
		port := cmp.Or(s.port, t.defaultPort())
		target := func(ctx context.Context) (netip.AddrPort, error) {
			addr, err := resolve(ctx)
			return netip.AddrPortFrom(addr, port), err
		}
		var client fwdExchanger
		conf := conf.Clone() // a transport may set its own ALPN: net/http writes h2 into the config it is given
		switch t {
		case fwdPlain:
			if !s.addr.IsValid() {
				return fmt.Errorf("upstream %s: plaintext needs an address", name)
			}
			client = newFwdPlain(netip.AddrPortFrom(s.addr, port), r.cfg.timeout)
		case fwdDoT:
			client = newFwdDoT(target, conf, r.cfg.timeout)
		case fwdDoH2, fwdDoH3:
			client = newFwdDoH(t, name, port, s.path, target, conf)
		case fwdDoQ:
			conf.NextProtos = []string{"doq"}
			client = &fwdDoQClient{target: target, tls: conf}
		default:
			return fmt.Errorf("upstream %s: unknown transport %d", name, t)
		}
		r.endpoints = append(r.endpoints, &fwdEndpoint{transport: t, client: client})
	}
	return nil
}

func (r *fwdRoute) close() {
	for _, e := range r.endpoints {
		e.client.close()
	}
}

// exchange asks the endpoints that are not cooling down, in order, until one answers; when every one is cooling down
// it asks them all. A failed endpoint cools down; one that answers is up again. The reply carries the query's ID.
func (r *fwdRoute) exchange(ctx context.Context, wire []byte) ([]byte, error) {
	if len(wire) < dnsHeaderLen {
		return nil, errFwdHeaderless
	}
	err := errFwdNoReply
	for _, skipDown := range [2]bool{true, false} {
		tried := false
		now := r.cfg.clock.nowTime().UnixNano()
		for _, e := range r.endpoints {
			if skipDown && now < e.downUntil.Load() {
				continue
			}
			tried = true
			reply, attemptErr := r.attempt(ctx, e, wire)
			if attemptErr == nil {
				return reply, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			err = attemptErr
		}
		if tried {
			break
		}
	}
	return nil, err
}

// attempt is one exchange on e within the attempt timeout. Plain and DoT get a random ID, DoH (RFC 8484 4.1) and DoQ
// (RFC 9250 4.2.1) ID 0.
func (r *fwdRoute) attempt(ctx context.Context, e *fwdEndpoint, wire []byte) ([]byte, error) {
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer r.cfg.clock.after(r.cfg.timeout, cancel)()
	q := slices.Clone(wire)
	var id uint16
	if e.transport == fwdPlain || e.transport == fwdDoT {
		id = uint16(rand.Uint32())
	}
	binary.BigEndian.PutUint16(q, id)
	reply, err := e.client.exchange(actx, q)
	if err != nil {
		if ctx.Err() == nil { // the attempt failed, not the client's query
			e.downUntil.Store(r.cfg.clock.nowTime().Add(r.cfg.cooldown).UnixNano())
		}
		return nil, err
	}
	if e.downUntil.Load() != 0 {
		e.downUntil.Store(0)
	}
	copy(reply, wire[:2])
	return reply, nil
}

// fwdRoutes picks a query's route: the longest domain override its name is in or under, or the default.
type fwdRoutes struct {
	def     *fwdRoute
	domains map[string]*fwdRoute // keyed by the domain's wire-format name, ASCII lowercased
}

func newFwdRoutes(def *fwdRoute, overrides map[string]*fwdRoute) (*fwdRoutes, error) {
	r := &fwdRoutes{def: def, domains: make(map[string]*fwdRoute, len(overrides))}
	for name, route := range overrides {
		key, err := fwdWireName(name)
		if err != nil {
			return nil, err
		}
		r.domains[string(key)] = route
	}
	return r, nil
}

// fwdWireName is name (a trailing dot optional) in wire format, ASCII lowercased as upstreamQuestion folds it.
func fwdWireName(name string) ([]byte, error) {
	trimmed := strings.TrimSuffix(name, ".")
	if trimmed == "" {
		return nil, fmt.Errorf("domain override %q is not below the root", name)
	}
	var out []byte
	for label := range strings.SplitSeq(trimmed, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("domain override %q has a label of %d octets", name, len(label))
		}
		out = append(out, byte(len(label)))
		for _, c := range []byte(label) {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			out = append(out, c)
		}
	}
	if out = append(out, 0); len(out) > 255 {
		return nil, fmt.Errorf("domain override %q is longer than 255 octets", name)
	}
	return out, nil
}

func (r *fwdRoutes) route(wire []byte) *fwdRoute {
	var q upstreamQuestion
	if len(r.domains) == 0 || !q.read(wire) {
		return r.def
	}
	name := q.name[:q.length]
	for off := 0; name[off] != 0; off += int(name[off]) + 1 {
		if route, ok := r.domains[string(name[off:])]; ok {
			return route
		}
	}
	return r.def
}

// fwdBootstrap resolves upstreams given by name through plain DNS servers of their own, so that reaching an upstream
// never depends on the resolver that forwards to it. It keeps each address for fwdBootstrapTTL.
type fwdBootstrap struct {
	resolver *net.Resolver
	clock    fwdClock
	mu       sync.Mutex
	cache    map[string]fwdResolved
}

type fwdResolved struct {
	addr  netip.Addr
	until time.Time
}

// fwdBootstrapTTL is how long a resolved upstream address is used before it is asked for again.
const fwdBootstrapTTL = 5 * time.Minute

// newFwdBootstrap asks servers in turn; with none it is nil, and upstreams given by name are refused.
func newFwdBootstrap(servers []netip.AddrPort, clock fwdClock) *fwdBootstrap {
	if len(servers) == 0 {
		return nil
	}
	var next atomic.Uint32
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, servers[int(next.Add(1)-1)%len(servers)].String())
	}
	return &fwdBootstrap{resolver: &net.Resolver{PreferGo: true, Dial: dial}, clock: clock, cache: map[string]fwdResolved{}}
}

func (b *fwdBootstrap) lookup(ctx context.Context, host string) (netip.Addr, error) {
	now := b.clock.nowTime()
	b.mu.Lock()
	r, ok := b.cache[host]
	b.mu.Unlock()
	if ok && now.Before(r.until) {
		return r.addr, nil
	}
	addrs, err := b.resolver.LookupNetIP(ctx, "ip", strings.TrimSuffix(host, ".")+".") // rooted: no search domains
	if err != nil {
		return netip.Addr{}, err
	}
	addr := addrs[0].Unmap()
	b.mu.Lock()
	b.cache[host] = fwdResolved{addr: addr, until: now.Add(fwdBootstrapTTL)}
	b.mu.Unlock()
	return addr, nil
}
