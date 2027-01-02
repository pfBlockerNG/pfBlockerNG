package dns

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
	"time"

	proxyproto "github.com/pires/go-proxyproto"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
)

// DNS over HTTPS (RFC 8484) behind TLS, with an optional trusted front end (HAProxy and the like) that tells us
// the real client by a PROXY protocol header and/or X-Forwarded-For.

const (
	dohPath       = "/dns-query"
	dohMediaType  = "application/dns-message"
	maxDoHParam   = 87380    // 65535 bytes in unpadded base64url: ceil(65535 * 4 / 3); dohWire's own bound, below which the header cap refuses first
	maxDoHHeaders = 16 << 10 // request headers: a request keeps them while it waits for a slot; a GET of a larger query has POST
)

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
	trusted []netip.Prefix // front ends: their PROXY header or X-Forwarded-For names the client
	acl     *ACL           // an untrusted TCP peer; a trusted front end is accepted and screened per request
	logf    func(format string, args ...any)
	// track puts the raw TCP connection in the set stop() cuts at the TCP level after its first wait; false when already
	// stopping, and the connection is then closed here. untrack takes it off the list when it closes.
	track   func(conn net.Conn) bool
	untrack func(conn net.Conn)
	// watch lists an untrusted peer's connection so that a later deny ends it (gateway.watchPeer); a trusted front end's
	// connection carries other clients and stays, its denied clients are screened per request
	watch func(peer func() netip.Addr, hangUp func()) (unwatch func(), denied bool)
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		peer := addrPortOf(conn.RemoteAddr()).Addr()
		// the TCP peer: a PROXY header or X-Forwarded-For is only believed from a trusted one, so only an untrusted denied
		// peer is closed here, before it holds a slot
		trusted := trusts(l.trusted, peer)
		if !trusted && l.acl.Lookup(peer.Unmap().WithZone("")) == ACLDrop {
			_ = conn.Close()
			continue
		}
		if !l.limit.take(l.logf) {
			_ = conn.Close()
			continue
		}
		unwatch := func() {}
		counted := &countedConn{Conn: conn, release: sync.OnceFunc(func() {
			unwatch()
			if l.untrack != nil {
				l.untrack(conn)
			}
			l.limit.release()
		})}
		if l.track != nil && !l.track(conn) {
			_ = counted.Close()
			continue
		}
		if !trusted {
			// A deny closes the connection under the server, which then closes counted: the release runs on the server's
			// goroutine, after unwatch is set here.
			var denied bool
			if unwatch, denied = l.watch(func() netip.Addr { return peer }, func() { _ = conn.Close() }); denied {
				_ = counted.Close()
				continue
			}
		}
		return counted, nil
	}
}

type countedConn struct {
	net.Conn
	release func()
}

func (c *countedConn) Close() error {
	c.release()
	return c.Conn.Close()
}

// connInfo is the TCP connection as the kernel sees it, whatever a PROXY header says. proxy is the connection's PROXY
// reader, nil unless the peer is trusted: its header is read by the time a request is handled, never in ConnContext.
type connInfo struct {
	peer, local netip.AddrPort
	proxy       *proxyproto.Conn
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
	return connInfo{peer: addrPortOf(c.RemoteAddr()), local: addrPortOf(c.LocalAddr()), proxy: proxy}
}

// serveDoH answers DoH on ln until stop() or the returned closeNow. Connections: TCP, the cap, PROXY header parsing for
// trusted peers only (everyone else's bytes are never parsed as one), TLS, HTTP.
func (g *gateway) serveDoH(ln *net.TCPListener, conf *tls.Config, trusted []netip.Prefix) (closeNow func()) {
	limited := &limitedListener{Listener: ln, limit: g.dohConns, trusted: trusted, acl: g.acl, logf: g.logf,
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
		MaxHeaderBytes:    maxDoHHeaders,
		// WriteTimeout is per stream over HTTP/2; WriteByteTimeout closes a connection the client stops reading, as
		// writeReply does on TCP and DoT. The flow-control windows are one DNS message: the request bodies a connection
		// may park unread stay as small as one POST, not Go's default megabyte. 65535 is also the least window a
		// connection may have.
		HTTP2: &http.HTTP2Config{MaxConcurrentStreams: g.limits.ConnQueries, WriteByteTimeout: g.tcpIdle,
			MaxReceiveBufferPerConnection: maxWire, MaxReceiveBufferPerStream: maxWire},
		ErrorLog: log.New(io.Discard, "", 0), // handshake failures of hostile clients are not events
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
		_ = srv.Serve(tls.NewListener(proxied, conf))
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

// refuseLinger bounds how long lingerClose reads and throws away what a refused client still sends.
const refuseLinger = 500 * time.Millisecond

// lingerClose ends a hijacked connection whose answer is sent while its client may still be sending a body. Closing the
// socket with those bytes unread would reset the connection, and a reset can throw away the answer before the client
// reads it. So the TCP write side is closed first (the client reads the answer, then the end), what still arrives is read
// and dropped for at most refuseLinger, and only then is the connection closed and its slot released.
func lingerClose(c net.Conn) {
	defer c.Close() //nolint:errcheck // the connection is done with either way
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

// serveDoHRequest answers one request. The ACL's deny aborts it; another path, another media type or a POST's
// Content-Length over a DNS message is refused unread. A POST with no Content-Length that turns out over a DNS message, and a POST
// whose read fails, are read and then refused. The connection closes after a refusal only when a body was left unread
// (a runt POST was read and keeps its connection). A GET's body is not read and does not hold back its answer or other requests.
func (g *gateway) serveDoHRequest(w http.ResponseWriter, r *http.Request, trusted []netip.Prefix) {
	if !g.enter() { // stopping
		retryLater(w)
		return
	}
	defer g.wg.Done()
	info := r.Context().Value(connInfoKey{}).(connInfo)
	src, dst := proxyEndpoints(requestClient(r, info, trusted), info.local)
	if g.acl.Lookup(src.Addr()) == ACLDrop {
		abortDoH(w, r)
	}
	if r.URL.Path != dohPath {
		refuseUnread(w, r, http.StatusNotFound)
		return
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
	disp, reply := g.screen(src.Addr(), info.local.Addr(), info.local.Addr(), clientDoH, wire)
	switch disp {
	case discard:
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	case hangUp:
		abortDoH(w, r)
	case toDecider:
		fwd := g.via(func(ctx context.Context, q []byte) []byte { return g.up.exchangeUDPThenTCP(ctx, src, dst, q) })
		var ok bool
		if reply, ok = g.resolveShared(r.Context(), src.Addr(), info.local.Addr(), clientDoH, wire, fwd); !ok {
			retryLater(w)
			return
		}
		if reply == nil {
			panic(http.ErrAbortHandler) // the decider dropped the query
		}
	}
	reply = forward.PadReply(wire, reply)
	w.Header().Set("Content-Type", dohMediaType)
	w.Header().Set("Cache-Control", "max-age=0")               // RFC 8484 5.1: the answer depends on who asks
	w.Header().Set("Content-Length", strconv.Itoa(len(reply))) // else an answer over 2 KiB goes chunked over HTTP/1.1
	_, _ = w.Write(reply)
}

// dohWire is the DNS query of the request (RFC 8484 4.1: GET with dns=base64url, POST with the message as body) or
// the status that refuses it. A POST's body over 65535 bytes is refused from its Content-Length, unread.
func dohWire(w http.ResponseWriter, r *http.Request) ([]byte, int) {
	switch r.Method {
	case http.MethodGet:
		// 0 is no body. Anything else must not delay the answer (HTTP/1) or keep the connection window (HTTP/2).
		if r.ContentLength != 0 {
			if r.ProtoMajor == 1 {
				_ = http.NewResponseController(w).EnableFullDuplex()
			} else {
				_ = r.Body.Close()
			}
		}
		param := strings.TrimRight(r.URL.Query().Get("dns"), "=") // padding is tolerated
		if param == "" {
			return nil, http.StatusBadRequest
		}
		if len(param) > maxDoHParam {
			return nil, http.StatusRequestEntityTooLarge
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
