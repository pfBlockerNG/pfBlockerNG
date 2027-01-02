package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
)

// plainListener is one --listen address: UDP and TCP on the same port.
type plainListener struct {
	udp *net.UDPConn
	tcp *net.TCPListener
}

func (l *plainListener) addr() netip.AddrPort { return l.tcp.Addr().(*net.TCPAddr).AddrPort() }

func (l *plainListener) close() {
	if l.tcp != nil {
		_ = l.tcp.Close()
	}
	if l.udp != nil {
		_ = l.udp.Close()
	}
}

// serve starts answering on l until stop() or the returned closeNow, whichever comes first.
func (g *gateway) serve(l *plainListener) (closeNow func()) {
	closeNow = g.closeOnStop(l.close)
	g.wg.Add(2)
	go g.serveUDP(l.udp)
	go g.serveTCP(l.tcp, nil)
	return closeNow
}

// closer is one thing stop() closes. run closes it at most once, whoever calls it.
type closer struct{ run func() }

// closeOnStop registers what stop() closes: a listener, or a server that owns its connections. The returned closeNow
// closes it at once and takes it off the list. A gateway that is stopping has taken its list already: what is registered
// then is closed here.
func (g *gateway) closeOnStop(closeFn func()) (closeNow func()) {
	c := &closer{run: sync.OnceFunc(closeFn)}
	g.mu.Lock()
	if g.ctx.Err() != nil {
		g.mu.Unlock()
		c.run()
		return c.run
	}
	g.closers = append(g.closers, c)
	g.mu.Unlock()
	return func() {
		g.mu.Lock()
		g.closers = slices.DeleteFunc(g.closers, func(x *closer) bool { return x == c })
		g.mu.Unlock()
		c.run()
	}
}

// stop ends serving: listeners are closed and queries in flight are cancelled. TCP and DoT connections answer what
// they hold with SERVFAIL and close, DoT with close_notify; DoQ connections get a CONNECTION_CLOSE (its closer waits
// up to stopBound for them). DoH connections are closed by their own serving goroutine, which stop() waits for, and
// one still open after stopBound is cut at the TCP level with the other client connections. What is still running
// after stopBound is closed, and after another stopBound stop gives up waiting. It reports whether everything drained:
// false means a query is still running.
//
// No closer may wait for a client without a bound of its own: DoQ's waits up to stopBound for its CONNECTION_CLOSEs,
// while a TLS close_notify has no such bound, so the DoH closer closes its listener and leaves the connections to the
// waits below.
func (g *gateway) stop() (drained bool) {
	g.unwatchACL()
	g.cancel()
	g.mu.Lock()
	closers := slices.Clone(g.closers) // a closer may wait: not under g.mu, which new connections and handlers take
	g.mu.Unlock()
	for _, c := range closers {
		c.run()
	}
	done := make(chan struct{})
	go func() { g.wg.Wait(); close(done) }()
	if g.waited(done) {
		return true
	}
	g.mu.Lock()
	for c := range g.clients { // the raw connections: a TLS or counted wrapper's Close takes g.mu
		_ = c.Close()
	}
	g.mu.Unlock()
	if g.clientsClosed != nil {
		g.clientsClosed()
	}
	if !g.waited(done) {
		g.logf("stop: serving goroutines still running after %s; not waiting for them", 2*g.stopBound)
		return false
	}
	return true
}

// waited reports whether done was closed within stopBound.
func (g *gateway) waited(done <-chan struct{}) bool {
	t := time.NewTimer(g.stopBound)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}

// pause backs off after an accept or read error, so a persistent one cannot spin the CPU.
func (g *gateway) pause() {
	select {
	case <-time.After(time.Second):
	case <-g.ctx.Done():
	}
}

func (g *gateway) shuttingDown(err error) bool {
	return g.ctx.Err() != nil || errors.Is(err, net.ErrClosed)
}

// --- UDP ---

func (g *gateway) serveUDP(conn *net.UDPConn) {
	defer g.wg.Done()
	local := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	buf := make([]byte, 65535)
	wildcard := local.Addr().IsUnspecified()
	var oob []byte
	var destination func([]byte) (netip.Addr, error)
	if wildcard {
		var err error
		if local.Addr().Is4() {
			err = ipv4.NewPacketConn(conn).SetControlMessage(ipv4.FlagDst, true)
			destination = func(b []byte) (netip.Addr, error) {
				var cm ipv4.ControlMessage
				if err := cm.Parse(b); err != nil {
					return netip.Addr{}, err
				}
				a, _ := netip.AddrFromSlice(cm.Dst)
				return a.Unmap(), nil
			}
		} else {
			err = ipv6.NewPacketConn(conn).SetControlMessage(ipv6.FlagDst, true)
			destination = func(b []byte) (netip.Addr, error) {
				var cm ipv6.ControlMessage
				if err := cm.Parse(b); err != nil {
					return netip.Addr{}, err
				}
				a, _ := netip.AddrFromSlice(cm.Dst)
				return a.Unmap(), nil
			}
		}
		if err != nil {
			g.logf("UDP listener metadata unavailable on %s: %v", local, err)
			destination = nil
		} else {
			oob = make([]byte, 128)
		}
	}
	metadataLogged := false
	for {
		n, oobn, flags, from, err := conn.ReadMsgUDPAddrPort(buf, oob)
		if err != nil {
			if g.shuttingDown(err) {
				return
			}
			g.logf("udp read on %s: %v", local, err)
			g.pause()
			continue
		}
		wire := bytes.Clone(buf[:n])
		listener := local.Addr()
		if wildcard {
			listener = netip.Addr{}
			if destination != nil {
				a, err := destination(oob[:oobn])
				if err == nil && flags&syscall.MSG_CTRUNC == 0 && a.IsValid() && !a.IsUnspecified() {
					listener = a
				} else if !metadataLogged {
					g.logf("UDP listener metadata unavailable on %s: destination missing or malformed (%v)", local, err)
					metadataLogged = true
				}
			}
		}
		src, dst := proxyEndpoints(from, local)
		disp, reply := g.screened(src.Addr(), dst.Addr(), listener, clientUDP, wire)
		reply, opened := g.replying(src.Addr(), true, wire, reply)
		switch disp {
		case replyNow:
			if opened != nil { // the other clients' queries do not wait with it
				g.sendUDPOnce(opened, conn, from, reply)
				continue
			}
			_, _ = conn.WriteToUDPAddrPort(reply, from)
		case toDecider:
			g.startUDPQuery(conn, from, src, dst, listener, wire)
		}
	}
}

// sendUDPOnce sends reply once opened is closed, a short time at most; at once when too many queries are in flight to wait with it.
func (g *gateway) sendUDPOnce(opened <-chan struct{}, conn *net.UDPConn, to netip.AddrPort, reply []byte) {
	if g.udpInflight.Add(1) > int64(g.limits.UDPQueries) {
		g.udpInflight.Add(-1)
		_, _ = conn.WriteToUDPAddrPort(reply, to)
		return
	}
	g.queries.Add(1)
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		defer g.queries.Done()
		<-opened
		if g.udpInflight.Add(-1) == 0 {
			g.udpOverload.Store(false)
		}
		_, _ = conn.WriteToUDPAddrPort(reply, to)
	}()
}

func (g *gateway) startUDPQuery(conn *net.UDPConn, from, src, dst netip.AddrPort, listener netip.Addr, wire []byte) {
	header, err := proxyHeader(src, dst, false)
	if err != nil {
		return
	}
	if g.udpInflight.Add(1) > int64(g.limits.UDPQueries) {
		g.udpInflight.Add(-1)
		if g.udpFloor.arm(&g.udpOverload) {
			g.logf("%d UDP queries in flight: dropping new ones until they drain", g.limits.UDPQueries)
		}
		return
	}
	g.queries.Add(1)
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		defer g.queries.Done()
		// The first FORWARD carries the client's own bytes (Unbound saw its UDP size) and its reply goes to the decider as
		// it is. Every later one is a query the decider built (the SafeSearch chase, whose answers it must read whole):
		// a truncated reply to it is asked again over TCP, as a client of a transport without a connection of its own is.
		first := true
		fwd := g.via(func(ctx context.Context, w []byte) []byte {
			if first {
				first = false
				return g.up.exchangeUDP(ctx, header, w)
			}
			return g.up.exchangeUDPThenTCP(ctx, src, dst, w)
		})
		reply := g.resolve(g.ctx, src.Addr(), listener, clientUDP, wire, fwd)
		if g.udpInflight.Add(-1) == 0 { // the slot is free before the reply goes out
			g.udpOverload.Store(false)
		}
		if reply != nil {
			_, _ = conn.WriteToUDPAddrPort(reply, from)
		}
	}()
}

// --- TCP ---

// serveTCP accepts length-framed DNS connections; with tlsConf they speak TLS first (DoT), under the same cap.
func (g *gateway) serveTCP(ln *net.TCPListener, tlsConf *tls.Config) {
	defer g.wg.Done()
	for {
		conn, err := ln.AcceptTCP()
		if err != nil {
			if g.shuttingDown(err) {
				return
			}
			g.logf("accept on %s: %v", ln.Addr(), err)
			g.pause()
			continue
		}
		peer := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
		if g.acl.Lookup(peer.Addr().Unmap().WithZone("")) == ACLDrop { // a denied client never holds a slot
			_ = conn.Close()
			continue
		}
		if g.tcpConns.Add(1) > int64(g.limits.TCPConns) {
			g.tcpConns.Add(-1)
			if g.tcpFloor.arm(&g.tcpOverload) {
				g.logf("TCP client limit of %d reached: closing new connections until the clients drain", g.limits.TCPConns)
			}
			_ = conn.Close()
			continue
		}
		g.wg.Add(1)
		go g.serveConn(conn, peer, tlsConf)
	}
}

// track registers conn for stop(); false when the gateway is already stopping.
func (g *gateway) track(conn net.Conn) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ctx.Err() != nil {
		return false
	}
	g.clients[conn] = struct{}{}
	return true
}

// untrack takes conn off the list stop() cuts, once it is closed or closing.
func (g *gateway) untrack(conn net.Conn) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.clients, conn)
}

// enter registers a request handler that stop() waits for, one the serving goroutine does not own (DoH: an
// http.Server does not wait for its handlers); false when the gateway is already stopping. The caller calls g.wg.Done.
func (g *gateway) enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.ctx.Err() != nil {
		return false
	}
	g.wg.Add(1)
	return true
}

// closeTLS ends a TLS connection with close_notify (RFC 8446 6.1). A peer that does not take it within bound is cut
// off at the TCP level: tls.Conn.Close alone gives it 5 s (it sets that write deadline itself), and the rc stop loop
// kills after 5 s.
func closeTLS(tc *tls.Conn, raw net.Conn, bound time.Duration) {
	cut := time.AfterFunc(bound, func() { _ = raw.Close() })
	_ = tc.Close()
	cut.Stop()
}

// handshakeTLS runs tc's handshake and reports whether it completed. stop() ends one that is still going by moving the
// connection's deadline back, the way serveConn wakes its reads, and not by a context given to crypto/tls: that closes the
// raw connection when the context is cancelled before HandshakeContext returns even if the handshake had finished, and a
// connection closed under its TLS session ends with no close_notify (RFC 8446 6.1). A handshake that did finish is served
// (serveConn sees the stop at its first read) and closed with the alert.
func (g *gateway) handshakeTLS(tc *tls.Conn) bool {
	woken := make(chan struct{})
	stop := context.AfterFunc(g.ctx, func() {
		defer close(woken)
		_ = tc.SetDeadline(time.Unix(1, 0))
	})
	err := tc.Handshake()
	if !stop() {
		<-woken // it has run or is running: it must not land on the close_notify's write
	}
	return err == nil
}

// serveConn answers one client connection: up to limits.ConnQueries queries at once, each reply written when it is ready
// (RFC 7766 6.2.1.1). Unbound is asked over UDP, as a DoH or DoQ client's query is; a truncated reply is asked again
// over the connection's own Unbound TCP connections. At the limit the connection is not read until a query is
// answered, nor while a query waits for a slot of the budget all TCP and DoT connections share: one that finds none
// within its whole-query limit is answered SERVFAIL. A client that closes its sending side between frames still gets
// its answers before the connection is closed, and so does one whose next read hits the idle timeout while a query is
// still running. Any other read
// error, a timeout with nothing running, a reply that cannot be written, or an ACL deny, abandons what is in flight. The slot
// was taken at accept, so the TLS handshake (bounded by g.handshake) happens inside it.
func (g *gateway) serveConn(conn *net.TCPConn, peer netip.AddrPort, tlsConf *tls.Config) {
	defer g.wg.Done()
	defer func() {
		g.untrack(conn)
		if g.tcpConns.Add(-1) == 0 {
			g.tcpOverload.Store(false)
		}
	}()
	defer conn.Close()
	if !g.track(conn) {
		return
	}
	ctx, cancel := context.WithCancel(g.ctx)
	defer cancel()
	var (
		hungUp  atomic.Bool // a deny ended the connection: nothing more is written to it
		wmu     sync.Mutex  // frames are written one at a time, each by one Write
		broken  bool        // a reply could not be written, or close_notify is being sent; guarded by wmu
		dmu     sync.Mutex  // orders a deny's deadline before the one tls.Conn.Close sets for close_notify
		closing bool        // close_notify is being sent: a deny leaves the deadline alone; guarded by dmu
		cut     *time.Timer // a deny's TCP-level close of a DoT connection; guarded by dmu
		endTLS  func()      // sends close_notify, once; nil until the DoT handshake completed; guarded by dmu
	)
	// A deny served from now on ends the connection at once. What is in flight is given up: its forwards fail, and nothing
	// more is written. A plain TCP connection is closed. A DoT connection is never closed under its session: the deny moves
	// its deadline back, which ends a handshake, a read or a reply being written, and a session that is up then ends with
	// close_notify at once, before the decider has given back the queries it still holds. Only a reply write that set its
	// own deadline after the deny's can hold the alert back; closeBound after the deny it is cut off at the TCP level.
	unwatch, denied := g.watchPeer(peer.Addr, func() {
		hungUp.Store(true)
		cancel()
		if tlsConf == nil {
			_ = conn.Close()
			return
		}
		dmu.Lock()
		if !closing {
			_ = conn.SetDeadline(time.Unix(1, 0))
			cut = time.AfterFunc(g.closeBound, func() { _ = conn.Close() }) // a reply write that set its own deadline after this one
		}
		end := endTLS
		dmu.Unlock()
		if end != nil { // the session is up: it ends here, whatever the connection's loop is waiting for
			end()
		}
	})
	defer unwatch()
	if denied {
		return
	}
	var stream net.Conn = conn
	if tlsConf != nil {
		tc := tls.Server(conn, tlsConf)
		_ = tc.SetDeadline(time.Now().Add(g.handshake))
		if ctx.Err() != nil { // a deny before the deadline above was set: its own was overwritten
			return
		}
		if !g.handshakeTLS(tc) {
			return
		}
		if g.dotHandshaken != nil {
			g.dotHandshaken()
		}
		end := sync.OnceFunc(func() {
			wmu.Lock() // a reply being written finishes or is cut off first, and none starts after
			broken = true
			wmu.Unlock()
			dmu.Lock()
			closing = true
			if cut != nil {
				cut.Stop()
			}
			dmu.Unlock()
			closeTLS(tc, conn, g.closeBound)
		})
		dmu.Lock()
		endTLS = end
		dmu.Unlock()
		defer end()
		stream = tc
	}
	listener := conn.LocalAddr().(*net.TCPAddr).AddrPort()
	src, dst := proxyEndpoints(peer, listener)
	plain := tlsConf == nil // DDR designates on plain DNS only; the name is answered on every transport
	transport := clientTCP
	if !plain {
		transport = clientDoT
	}
	header, err := proxyHeader(src, dst, true)
	if err != nil {
		return
	}
	udpHeader, err := proxyHeader(src, dst, false)
	if err != nil {
		return
	}
	pool := g.up.newPool(header)
	fwd := g.via(func(ctx context.Context, wire []byte) []byte {
		return g.up.exchangeUDPThenPool(ctx, udpHeader, pool, wire)
	})
	var (
		handlers sync.WaitGroup
		slots    = make(chan struct{}, g.limits.ConnQueries)
	)
	defer func() { // the handlers end before the stream closes, unless a deny ended it first (endTLS keeps its Close off any Write)
		cancel()
		handlers.Wait()
		pool.close()
	}()
	context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Unix(1, 0)) }) // ends the read below: the client left, a write failed, or stop()
	write := func(wire, reply []byte) {
		if !plain {
			reply = forward.PadReply(wire, reply)
		}
		wmu.Lock()
		defer wmu.Unlock()
		if !broken && !hungUp.Load() && g.writeReply(stream, reply) != nil {
			broken = true
			cancel() // a client that cannot be written to is as good as gone
		}
	}
	for {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		wire, err := g.readQuery(ctx, stream)
		if err != nil {
			// EOF waits: the client half-closed, and what it asked is owed an answer. A read timeout waits too:
			// a query still running keeps its own budget, and one the context already cancelled ends at once.
			if errors.Is(err, io.EOF) || readTimedOut(err) {
				handlers.Wait()
			}
			return
		}
		switch disp, reply := g.screen(src.Addr(), dst.Addr(), listener.Addr(), transport, wire); disp {
		case hangUp: // a deny this frame met before it reached the connection: ended as that deny would have
			hungUp.Store(true)
			dmu.Lock()
			end := endTLS
			dmu.Unlock()
			if end != nil {
				end()
			}
			return
		case replyNow:
			write(wire, reply)
			<-slots
		case discard:
			<-slots
		case toDecider:
			qctx, done := context.WithTimeout(ctx, 2*g.timeout+g.grace) // the wait counts against the query's limit
			if !g.tcpQueries.take(qctx, g.logf) {
				done()
				if ctx.Err() != nil {
					return
				}
				write(wire, buildServfail(wire))
				<-slots
				continue
			}
			handlers.Go(func() {
				defer func() {
					done()
					g.tcpQueries.release()
					<-slots
				}()
				if reply := g.resolve(qctx, src.Addr(), listener.Addr(), transport, wire, fwd); reply != nil {
					write(wire, reply)
				}
			})
		}
	}
}

// readQuery reads one length-framed query. io.EOF means the client closed between frames; EOF inside a frame is
// io.ErrUnexpectedEOF.
func (g *gateway) readQuery(ctx context.Context, conn net.Conn) ([]byte, error) {
	var size [2]byte
	if err := g.readFull(ctx, conn, size[:]); err != nil {
		return nil, err
	}
	wire := make([]byte, binary.BigEndian.Uint16(size[:]))
	err := g.readFull(ctx, conn, wire)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return wire, err
}

// readFull fills buf within one idle timeout. A ctx that ended wakes the read by moving the deadline back; the check
// after the new deadline is set keeps that wake-up from being overwritten.
func (g *gateway) readFull(ctx context.Context, conn net.Conn, buf []byte) error {
	_ = conn.SetReadDeadline(time.Now().Add(g.tcpIdle))
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := io.ReadFull(conn, buf)
	return err
}

// readTimedOut is a read deadline: the idle timeout, or the one the connection's context moved back when it ended.
func readTimedOut(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// writeReply gives a client that never reads one idle timeout, then gives up on it.
func (g *gateway) writeReply(conn net.Conn, reply []byte) error {
	_ = conn.SetWriteDeadline(time.Now().Add(g.tcpIdle))
	_, err := conn.Write(append(binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(reply)), uint16(len(reply))), reply...))
	return err
}
