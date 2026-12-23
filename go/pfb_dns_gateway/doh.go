package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
)

// DNS over HTTPS (RFC 8484) behind TLS, with an optional trusted front end (HAProxy and the like) that tells us
// the real client by a PROXY protocol header and/or X-Forwarded-For.

const (
	dohPath       = "/dns-query"
	dohMediaType  = "application/dns-message"
	maxDoHStreams = 100 // concurrent HTTP/2 streams per connection, as DoQ's
	// maxDoHHeaderBytes is the request-header bound: 16 KiB. A GET carries its query in the request line, which counts
	// against it.
	maxDoHHeaderBytes = 16 << 10
	// maxDoHBodies is the POST bodies all DoH requests may hold at once, in bytes: one DNS message of the largest size
	// for each DoH and DoQ query in flight. One address holds at most its share of the queries, half of it.
	maxDoHBodies = maxMuxInflight * maxWire
)

// bodyBudget is the bytes of request bodies held at once. The refusals of one burst are logged once.
type bodyBudget struct {
	max  int64
	n    atomic.Int64
	over atomic.Bool // set when the burst is logged, cleared when nothing is held
}

// take reserves size bytes. false means they would take the budget past max, and nothing is reserved.
func (b *bodyBudget) take(size int64, logf func(format string, args ...any)) bool {
	if b.n.Add(size) <= b.max {
		return true
	}
	b.n.Add(-size)
	if b.over.CompareAndSwap(false, true) {
		logf("DoH request bodies of %d bytes held: refusing new ones until they drain", b.max)
	}
	return false
}

func (b *bodyBudget) release(size int64) {
	if b.n.Add(-size) == 0 {
		b.over.Store(false)
	}
}

// parseTrusted turns --doh-trusted values into prefixes: a prefix is masked, a bare address is /32 or /128. A value
// that is neither is logged and dropped, never fatal: a stored setting must not crash-loop the only :53 listener.
func parseTrusted(values []string, logf func(format string, args ...any)) []netip.Prefix {
	var trusted []netip.Prefix
	for _, v := range values {
		if p, err := netip.ParsePrefix(v); err == nil {
			trusted = append(trusted, p.Masked())
		} else if a, err := netip.ParseAddr(v); err == nil {
			a = a.Unmap().WithZone("")
			trusted = append(trusted, netip.PrefixFrom(a, a.BitLen()))
		} else {
			logf("ignoring --doh-trusted %q: not an IP address or an address/length prefix", v)
		}
	}
	return trusted
}

func trusts(prefixes []netip.Prefix, addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
}

func addrPortOf(a net.Addr) netip.AddrPort {
	ap, _ := netip.ParseAddrPort(a.String())
	return ap
}

// limitedListener closes the connections over the cap at accept, so a flood cannot queue up in the backlog.
type limitedListener struct {
	net.Listener
	limit   *connLimit
	refused *connLimit // in place of limit and a share of it, for an untrusted peer the ACL refuses when it connects
	addrs   *addrLimit // what one address may hold of limit, at most perAddr
	perAddr int
	trusted []netip.Prefix // front ends: their connections carry many clients, so they hold no share
	acl     *ACL           // an untrusted TCP peer; a trusted front end is accepted and screened per request
	logf    func(format string, args ...any)
	// track lists the raw connection among those stop() cuts at the TCP level, because closing a DoH connection sends a
	// TLS close_notify and a client that does not read it would hold that close up; false when the gateway is already
	// stopping, and the connection is then closed here. untrack takes it off the list when it closes.
	track   func(conn net.Conn) bool
	untrack func(conn net.Conn)
	// watch lists an untrusted peer's connection so that a later deny ends it (gateway.watchPeer). A trusted front end's
	// connection carries other clients and stays, its denied clients screened per request, unless its PROXY header names
	// a client: it is then listed for that client from its TLS handshake (watchNamedInHandshake).
	watch func(peer func() netip.Addr, hangUp func()) (unwatch func(), denied bool)
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		peer := addrPortOf(conn.RemoteAddr()).Addr()
		untrusted := !trusts(l.trusted, peer) // the TCP peer: a PROXY header or X-Forwarded-For is only believed from a trusted one
		limit, metered := l.limit, untrusted  // metered: the peer's address holds a share of limit
		if untrusted {
			switch l.acl.Lookup(addrKey(peer)) {
			case ACLDrop: // never holds a slot
				_ = conn.Close()
				continue
			case ACLRefuse:
				limit, metered = l.refused, false
			}
		}
		if metered && !l.addrs.take(peer, l.perAddr, "DoH connections", l.logf) {
			_ = conn.Close()
			continue
		}
		if limit.take(l.logf) {
			unwatch := func() {}
			counted := &countedConn{Conn: conn, release: sync.OnceFunc(func() {
				unwatch()
				l.untrack(conn)
				limit.release()
				if metered {
					l.addrs.release(peer)
				}
			})}
			if !l.track(conn) {
				_ = counted.Close()
				continue
			}
			if untrusted {
				// A deny closes the connection under the server, which then closes counted: the release runs on the
				// server's goroutine, after unwatch is set here.
				var denied bool
				if unwatch, denied = l.watch(func() netip.Addr { return peer }, func() { _ = conn.Close() }); denied {
					_ = counted.Close()
					continue
				}
			} else {
				counted.watch = l.watch // listed once its PROXY header names a client (watchNamed)
			}
			return counted, nil
		}
		if metered {
			l.addrs.release(peer)
		}
		_ = conn.Close()
	}
}

type countedConn struct {
	net.Conn
	release func()

	// watch is set for a trusted peer only. Its connection carries other clients unless its PROXY header names one; it is
	// then that client's and is listed once, in its TLS handshake (watchNamedInHandshake), so that a later deny of the
	// client ends it.
	watch     func(peer func() netip.Addr, hangUp func()) (unwatch func(), denied bool)
	watchOnce sync.Once
	mu        sync.Mutex
	closed    bool
	unwatch   func()
}

func (c *countedConn) Close() error {
	c.mu.Lock()
	c.closed = true
	unwatch := c.unwatch
	c.unwatch = nil
	c.mu.Unlock()
	if unwatch != nil {
		unwatch()
	}
	c.release()
	return c.Conn.Close()
}

// hangUp ends the connection at the TCP level, as a deny of a watched peer does; the server then closes c.
func (c *countedConn) hangUp() { _ = c.Conn.Close() }

// watchNamed lists the connection for a deny of client, the source its PROXY header named, once; denied reports that
// the client is denied now, and the caller ends the connection. A deny served after the listing ends it.
func (c *countedConn) watchNamed(client netip.Addr) (denied bool) {
	if c.watch == nil {
		return false
	}
	c.watchOnce.Do(func() {
		var unwatch func()
		unwatch, denied = c.watch(func() netip.Addr { return client }, c.hangUp)
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			unwatch()
			return
		}
		c.unwatch = unwatch
		c.mu.Unlock()
	})
	return denied
}

var errDeniedClient = errors.New("the ACL denies the client the PROXY header names")

// watchNamedInHandshake is tls.Config.GetConfigForClient for DoH. The PROXY header has been read by the time of the
// ClientHello, on the connection's own goroutine: a connection whose header names the client is that client's and is
// listed for a deny from here, before it asks anything, and the handshake of a client denied already fails.
func watchNamedInHandshake(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	p, ok := hello.Conn.(*proxyproto.Conn)
	if !ok || !(connInfo{proxy: p}).namedByProxy() {
		return nil, nil
	}
	if counted, ok := p.Raw().(*countedConn); ok && counted.watchNamed(addrPortOf(p.ProxyHeader().SourceAddr).Addr()) {
		return nil, errDeniedClient
	}
	return nil, nil
}

// connInfo is the TCP connection as the kernel sees it, whatever a PROXY header says. proxy is the connection's PROXY
// reader, nil unless the peer is trusted: its header is read by the time a request is handled, never in ConnContext.
// counted is the connection the listener accepted.
type connInfo struct {
	peer, local netip.AddrPort
	proxy       *proxyproto.Conn
	counted     *countedConn
}

// namedByProxy reports whether the connection's PROXY header named a client: a header that is not LOCAL and has an
// IP address. An address equal to the peer's own IP counts.
func (c connInfo) namedByProxy() bool {
	if c.proxy == nil {
		return false
	}
	h := c.proxy.ProxyHeader()
	return h != nil && !h.Command.IsLocal() && h.SourceAddr != nil && addrPortOf(h.SourceAddr).IsValid()
}

type connInfoKey struct{}

func rawConnInfo(c net.Conn) connInfo {
	if t, ok := c.(*tls.Conn); ok {
		c = t.NetConn()
	}
	var proxy *proxyproto.Conn
	if p, ok := c.(*proxyproto.Conn); ok {
		proxy, c = p, p.Raw()
	}
	counted, _ := c.(*countedConn)
	return connInfo{peer: addrPortOf(c.RemoteAddr()), local: addrPortOf(c.LocalAddr()), proxy: proxy, counted: counted}
}

// serveDoH answers DoH on ln until stop() or the returned closeNow. Connections: TCP, the cap, PROXY header parsing for
// trusted peers only (everyone else's bytes are never parsed as one), TLS, HTTP.
func (g *gateway) serveDoH(ln *net.TCPListener, conf *tls.Config, trusted []netip.Prefix) (closeNow func()) {
	limited := &limitedListener{Listener: ln, limit: g.dohConns, refused: g.dohRefused, addrs: &g.dohAddrs, perAddr: g.dohPerAddr, trusted: trusted, acl: g.acl, logf: g.logf,
		watch: g.watchPeer, track: g.track, untrack: g.untrack}
	proxied := &proxyproto.Listener{
		Listener:          limited,
		ReadHeaderTimeout: g.handshake,
		ConnPolicy: func(o proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
			if trusts(trusted, addrPortOf(o.Upstream).Addr()) {
				return proxyproto.USE, nil
			}
			return proxyproto.SKIP, nil
		},
	}
	srv := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { g.serveDoHRequest(w, r, trusted) }),
		ReadHeaderTimeout: g.handshake,
		ReadTimeout:       g.tcpIdle,
		WriteTimeout:      2*g.timeout + g.grace + g.tcpIdle,
		IdleTimeout:       g.tcpIdle,
		MaxHeaderBytes:    maxDoHHeaderBytes,
		// The flow-control windows of one DNS message: unread request bodies parked by HTTP/2 stay as small as one POST,
		// not Go's default megabyte, and are outside dohBodies. 65535 is also the least window a connection may have.
		// WriteTimeout is per stream over HTTP/2; WriteByteTimeout closes a connection the client stops reading, as
		// writeReply does on TCP and DoT.
		HTTP2: &http.HTTP2Config{MaxConcurrentStreams: maxDoHStreams, MaxReceiveBufferPerConnection: maxWire,
			MaxReceiveBufferPerStream: maxWire, WriteByteTimeout: g.tcpIdle},
		ErrorLog: log.New(io.Discard, "", 0), // failed client handshakes are not events
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connInfoKey{}, rawConnInfo(c))
		},
	}
	// The closer closes the listener only: srv.Close() closes every connection with a close_notify, which waits for its
	// client, and stop() runs its closers before its bounded waits. The server is closed once Serve has returned, on the
	// serving goroutine stop() waits for, and a connection still open then is cut at the TCP level with the others.
	closeNow = g.closeOnStop(func() { _ = ln.Close() })
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		dohConf := conf.Clone()
		dohConf.GetConfigForClient = watchNamedInHandshake
		_ = srv.Serve(tls.NewListener(proxied, dohConf))
		_ = srv.Close()
	}()
	return closeNow
}

// abortDoH ends a request with nothing sent: the client sees the request reset. Over HTTP/2 that resets the stream. Over
// HTTP/1.1 the connection is closed at once: the server would otherwise first read what is left of the body, as long as
// the client takes to send it.
func abortDoH(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor == 1 {
		if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
			_ = c.Close()
		}
	}
	panic(http.ErrAbortHandler)
}

// retryLater is HTTP's own overload signal: a front end or client can try another server.
func retryLater(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
}

// refuseUnread answers status to a request whose body is not read. Over HTTP/1.x, when the request has a body, the
// connection then ends without waiting for it: the server would otherwise read what is left of it, as long as the client
// takes to send it, and the socket and its DoH slot would be held that long (lingerClose). The answer carries its length,
// so the client has all of it when the connection ends. A request with no body (a GET, or a Content-Length of 0) leaves
// nothing unread and keeps its connection.
func refuseUnread(w http.ResponseWriter, r *http.Request, status int) {
	if status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "1")
	}
	if r.ProtoMajor != 1 || r.Body == http.NoBody {
		http.Error(w, http.StatusText(status), status)
		return
	}
	body := http.StatusText(status) + "\n"
	h := w.Header()
	h.Set("Connection", "close")
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
	rc := http.NewResponseController(w)
	if rc.Flush() == nil {
		if c, _, err := rc.Hijack(); err == nil {
			lingerClose(c)
		}
	}
}

// refuseLinger bounds how long lingerClose reads and throws away what a refused client still sends. A DoQ connection of a
// client the ACL refuses is closed this long after its answer.
const refuseLinger = 500 * time.Millisecond

// lingerClose ends a connection whose answer is sent while its client may still be sending: the body of a refused DoH
// request, or another query of a TCP or DoT client the ACL refuses. Closing the
// socket with those bytes unread would reset the connection, and a reset can throw away the answer before the client
// reads it. So the TCP write side is closed first (the client reads the answer, then the end), what still arrives is read
// and dropped for at most refuseLinger, and only then is the connection closed and its slot released.
func lingerClose(c net.Conn) {
	defer func(c net.Conn) { _ = c.Close() }(c)
	if t, ok := c.(*tls.Conn); ok {
		_ = t.CloseWrite() // close_notify: TLS's own end of the answer
		c = t.NetConn()
	}
	if p, ok := c.(*proxyproto.Conn); ok {
		c = p.Raw()
	}
	if counted, ok := c.(*countedConn); ok {
		c = counted.Conn
	}
	tcp, ok := c.(*net.TCPConn)
	if !ok || tcp.CloseWrite() != nil {
		return
	}
	_ = tcp.SetReadDeadline(time.Now().Add(refuseLinger))
	_, _ = io.Copy(io.Discard, tcp)
}

// serveDoHRequest answers one request. Its headers alone decide whether anything more of it is read: the ACL's deny aborts
// it, a client over its share of the DoH and DoQ queries (held from here to the answer) and a POST whose body would take the
// bodies held past maxDoHBodies are told to retry later. The gateway never reads the body of a request it refuses, and over
// HTTP/1.x it closes the connection of such a request that has a body once the refusal is sent (refuseUnread).
func (g *gateway) serveDoHRequest(w http.ResponseWriter, r *http.Request, trusted []netip.Prefix) {
	if !g.enter() { // stopping
		retryLater(w)
		return
	}
	defer g.wg.Done()
	info := r.Context().Value(connInfoKey{}).(connInfo)
	src, dst := proxyEndpoints(requestClient(r, info, trusted), info.local)
	named := info.namedByProxy() && info.counted != nil // the connection is this client's alone, listed in its handshake
	switch g.acl.Lookup(src.Addr()) {
	case ACLDrop: // a connection named for this client is ended by the deny watch it joined in its handshake
		abortDoH(w, r)
	case ACLRefuse:
		// A trusted front end's connection carries other clients too, unless its PROXY header named this one: the client
		// then holds the whole connection.
		if !trusts(trusted, info.peer.Addr()) || named {
			w.Header().Set("Connection", "close") // over HTTP/2 the server sends GOAWAY and ends the connection after the answer
		}
	}
	if r.URL.Path != dohPath {
		refuseUnread(w, r, http.StatusNotFound)
		return
	}
	if !g.muxAddrs.take(src.Addr(), g.muxPerAddr, "DoH and DoQ queries", g.logf) {
		refuseUnread(w, r, http.StatusServiceUnavailable)
		return
	}
	defer g.muxAddrs.release(src.Addr())
	if r.Method == http.MethodPost {
		if r.ContentLength > maxWire { // too large whatever the budget holds
			refuseUnread(w, r, http.StatusRequestEntityTooLarge)
			return
		}
		size := r.ContentLength
		if size < 0 { // no Content-Length: the body may be a whole DNS message; past maxWire dohWire stops reading it
			size = maxWire
		}
		if !g.dohBodies.take(size, g.logf) {
			refuseUnread(w, r, http.StatusServiceUnavailable)
			return
		}
		defer g.dohBodies.release(size)
	}
	wire, status := dohWire(w, r)
	if status == http.StatusMethodNotAllowed {
		w.Header().Set("Allow", "GET, POST")
	}
	if status != 0 {
		refuseUnread(w, r, status)
		return
	}
	// The name is answered for the listener's own address; dst is the PROXYv2 form, which differs when the families do.
	disp, reply := g.screen(src.Addr(), info.local.Addr(), false, false, wire)
	switch disp {
	case discard:
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	case hangUp:
		abortDoH(w, r)
	case toDecider:
		// The place, like the share, is held until the reply is written or the request ends: a reply waiting for the
		// client to read it is still one of the client's queries.
		if !g.takeMuxPlace() {
			retryLater(w)
			return
		}
		defer g.releaseMuxPlace()
		fwd := func(ctx context.Context, q []byte) []byte { return g.up.exchangeUDPThenTCP(ctx, src, dst, q) }
		if reply = g.resolve(r.Context(), src.Addr(), info.local.Addr(), clientDoH, wire, fwd); reply == nil {
			panic(http.ErrAbortHandler) // the decider dropped the query
		}
	}
	h := w.Header()
	h.Set("Content-Type", dohMediaType)
	h.Set("Cache-Control", "max-age=0") // RFC 8484 5.1: the answer depends on who asks
	h.Set("Content-Length", strconv.Itoa(len(reply)))
	// Flushed here, not after the handler returns: the reply is written while the place and the share are held. The
	// length keeps HTTP/1.1 from switching to chunked encoding for the flush.
	if _, err := w.Write(reply); err == nil {
		_ = http.NewResponseController(w).Flush()
	}
}

// dohWire is the DNS query of the request (RFC 8484 4.1: GET with dns=base64url, POST with the message as body) or
// the status that refuses it. A body over 65535 bytes is refused from its Content-Length, unread. A GET's length is
// bounded by maxDoHHeaderBytes.
func dohWire(w http.ResponseWriter, r *http.Request) ([]byte, int) {
	switch r.Method {
	case http.MethodGet:
		param := strings.TrimRight(r.URL.Query().Get("dns"), "=") // padding is tolerated
		if param == "" {
			return nil, http.StatusBadRequest
		}
		wire, err := base64.RawURLEncoding.DecodeString(param)
		if err != nil {
			return nil, http.StatusBadRequest
		}
		return wire, 0
	case http.MethodPost:
		if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != dohMediaType {
			return nil, http.StatusUnsupportedMediaType
		}
		if r.ContentLength > maxWire {
			return nil, http.StatusRequestEntityTooLarge
		}
		wire, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWire))
		var tooBig *http.MaxBytesError
		switch {
		case errors.As(err, &tooBig):
			return nil, http.StatusRequestEntityTooLarge
		case err != nil:
			return nil, http.StatusBadRequest
		}
		return wire, 0
	}
	return nil, http.StatusMethodNotAllowed
}

// requestClient is the client of a request: the PROXY source when the trusted peer's header named one, else the TCP
// peer. Only without such a source, for a trusted peer, the rightmost entry of the last X-Forwarded-For header replaces
// it when that entry is an address (HAProxy's `option forwardfor` appends its own header line, so only the last one is
// the front end's).
func requestClient(r *http.Request, info connInfo, trusted []netip.Prefix) netip.AddrPort {
	client := info.peer
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil { // a PROXY header with no IP source leaves the peer
		client = ap
	}
	if info.namedByProxy() { // at the peer's own IP too: X-Forwarded-For must not replace a named source
		return client
	}
	if !trusts(trusted, info.peer.Addr()) {
		return client
	}
	forwarded := r.Header.Values("X-Forwarded-For")
	if len(forwarded) == 0 {
		return client
	}
	last := forwarded[len(forwarded)-1]
	if ip, err := netip.ParseAddr(strings.TrimSpace(last[strings.LastIndexByte(last, ',')+1:])); err == nil {
		return netip.AddrPortFrom(ip, 0)
	}
	return client
}
