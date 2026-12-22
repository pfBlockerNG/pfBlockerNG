package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

// DNS over QUIC (RFC 9250): ALPN doq, one bidirectional stream per query, each message behind a 2-byte length.

// RFC 9250 4.3 error codes.
const (
	doqNoError          = 0x0
	doqInternalError    = 0x1
	doqProtocolError    = 0x2
	doqRequestCancelled = 0x3

	maxDoQStreams           = 100              // concurrent query streams per connection
	doqIdleTimeout          = 30 * time.Second // QUIC idle timeout; RFC 9250 4.4 asks for it to be negotiated
	defaultDoQHandshakeIdle = 5 * time.Second  // quic-go's handshake idle timeout, set explicitly; not g.handshake (10s)

	// One stream carries one DNS message (maxWire). The connection window is every stream it may hold.
	// A zero quic.Config receive window selects quic-go's default, which is not a DNS message.
	doqStreamReceiveWindow = maxWire
	doqConnReceiveWindow   = maxWire * maxDoQStreams
)

// doqConns is the accepted connections of one DoQ listener. quic-go's Listener.Close leaves accepted connections
// open and Transport.Close ends them without a CONNECTION_CLOSE, so stop() closes each one itself, before either.
type doqConns struct {
	mu   sync.Mutex
	open map[*quic.Conn]struct{}
}

func (c *doqConns) add(conn *quic.Conn) {
	c.mu.Lock()
	c.open[conn] = struct{}{}
	c.mu.Unlock()
}

func (c *doqConns) remove(conn *quic.Conn) {
	c.mu.Lock()
	delete(c.open, conn)
	c.mu.Unlock()
}

// closeAll ends every connection with DOQ_NO_ERROR (RFC 9250 4.3: a graceful close) and returns once each
// CONNECTION_CLOSE has been sent.
func (c *doqConns) closeAll() {
	c.mu.Lock()
	open := slices.Collect(maps.Keys(c.open))
	c.mu.Unlock()
	var wg sync.WaitGroup
	for _, conn := range open {
		wg.Go(func() { _ = conn.CloseWithError(doqNoError, "") })
	}
	wg.Wait()
}

// doqQUICConfig is the listener config, one for every connection. A keepalive would also keep a finished
// connection up, so it is not set. The idle timeout is the resolve budget when that is longer than
// doqIdleTimeout, and doqIdleTimeout otherwise: an in-flight query is not cut off, and a quiet connection
// still ends. The stream cap, a receive window of one DNS message per stream, enough of them for every
// stream the connection may hold, and an explicit HandshakeIdleTimeout: an admitted connection holds its
// slot until the handshake finishes or this idle timeout.
func (g *gateway) doqQUICConfig() *quic.Config {
	budget := 2*g.timeout + g.grace
	return &quic.Config{
		MaxIncomingStreams:             maxDoQStreams,
		MaxIncomingUniStreams:          -1,
		MaxIdleTimeout:                 max(doqIdleTimeout, budget),
		HandshakeIdleTimeout:           g.doqHandshakeIdle,
		InitialStreamReceiveWindow:     doqStreamReceiveWindow,
		MaxStreamReceiveWindow:         doqStreamReceiveWindow,
		InitialConnectionReceiveWindow: doqConnReceiveWindow,
		MaxConnectionReceiveWindow:     doqConnReceiveWindow,
	}
}

// doqQueryContext is the context resolve sees for one DoQ query. It ends when the gateway stops, the
// connection ends, or the stream ends (the peer's STOP_SENDING), so a dropped connection or a
// cancelled stream releases the shared in-flight slot instead of holding it for 2*timeout+grace. The server
// passes the stream's context, which quic-go makes a child of the connection's.
func doqQueryContext(gateway, stream context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(gateway)
	stop := context.AfterFunc(stream, cancel)
	return ctx, func() {
		stop() // unregisters the AfterFunc, so a long-lived parent does not keep one callback per query
		// cancel() drops this child of the gateway context when the caller stops the query.
		// AfterFunc runs only when a parent ends, so removing cancel() leaves every query
		// context registered until the gateway itself stops.
		cancel()
	}
}

// serveDoQ serves QUIC on udp until stop() or the returned closeNow; when QUIC cannot listen on udp it is closed, the
// reason is logged and returned. No 0-RTT (a replayed query is not harmless here) and no unidirectional streams
// (RFC 9250 4.3.3 makes opening one a protocol error). Connections are admitted before their handshake.
func (g *gateway) serveDoQ(udp *net.UDPConn, conf *tls.Config) (closeNow func(), err error) {
	// A slot taken at the first Initial packet is only safe when its source is real: a Retry proves it first.
	tr := &quic.Transport{Conn: udp, ConnContext: g.admitDoQ, VerifySourceAddress: func(net.Addr) bool { return true }}
	ln, err := tr.Listen(conf, g.doqQUICConfig())
	if err != nil {
		g.logf("DoQ on %s: %v", udp.LocalAddr(), err)
		_ = udp.Close()
		return nil, err
	}
	conns := &doqConns{open: map[*quic.Conn]struct{}{}}
	acceptEnded := make(chan struct{})
	closeNow = g.closeOnStop(func() {
		closed := make(chan struct{})
		go func() {
			defer close(closed)
			_ = ln.Close() // refuses the handshakes still running; Accept hands out what is queued, then ends
			if g.doqListenerClosed != nil {
				g.doqListenerClosed()
			}
			<-acceptEnded // so every connection is registered, or already closed
			conns.closeAll()
		}()
		t := time.NewTimer(g.stopBound)
		defer t.Stop()
		select {
		case <-closed:
		case <-t.C:
			g.logf("DoQ on %s: connections still open after %s; closing the socket", udp.LocalAddr(), g.stopBound)
		}
		_ = tr.Close() // sends no CONNECTION_CLOSE: every connection was closed above
		_ = udp.Close()
	})
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		defer close(acceptEnded)
		for {
			conn, err := ln.Accept(context.Background()) // not g.ctx: after Close it still hands out the queue
			if err != nil {
				if g.shuttingDown(err) || errors.Is(err, quic.ErrServerClosed) {
					return
				}
				g.logf("accept on %s: %v", ln.Addr(), err)
				g.pause()
				continue
			}
			if g.doqAccepted != nil {
				g.doqAccepted()
			}
			conns.add(conn)
			if share := shareOf(conn); share != nil {
				share.accepted(conn)
			}
			context.AfterFunc(conn.Context(), func() { conns.remove(conn) }) // the context ends after the close is on the wire
			g.wg.Add(1)
			go g.serveQUICConn(conn)
		}
	}()
	return closeNow, nil
}

// admitDoQ runs before the handshake (quic-go's ConnContext): an address the ACL denies never holds a slot, one it
// refuses holds one of doqRefused only, wherever the connection moves later, and a connection over the cap is refused
// with CONNECTION_REFUSED. The slot is freed when the connection ends or its
// handshake fails, which is when ctx ends. The open connections' shares are moved to their current addresses first,
// so the newcomer's address is judged by what is on it now.
func (g *gateway) admitDoQ(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
	peer := addrKey(addrPortOf(info.RemoteAddr).Addr())
	switch g.acl.Lookup(peer) {
	case ACLDrop:
		return nil, errors.New("client denied by the ACL")
	case ACLRefuse:
		if !g.doqRefused.take(g.logf) {
			return nil, errors.New("DoQ connection limit of refused clients reached")
		}
		context.AfterFunc(ctx, g.doqRefused.release)
		return ctx, nil
	}
	g.followDoQMoves()
	if !g.doqAddrs.take(peer, g.doqPerAddr, "DoQ connections", g.logf) {
		return nil, errors.New("DoQ connection limit of the address reached")
	}
	if !g.doqConns.take(g.logf) {
		g.doqAddrs.release(peer)
		return nil, errors.New("DoQ connection limit reached")
	}
	share := &doqShare{addr: peer}
	g.mu.Lock()
	g.doqShares[share] = struct{}{}
	g.mu.Unlock()
	context.AfterFunc(ctx, func() {
		g.mu.Lock()
		delete(g.doqShares, share)
		g.mu.Unlock()
		g.doqConns.release()
		share.release(&g.doqAddrs)
	})
	return context.WithValue(ctx, doqShareKey{}, share), nil
}

// doqShare is where one admitted DoQ connection is counted in g.doqAddrs. The client's address can change while the
// connection is open (a new lease, a NAT rebinding), and RemoteAddr follows it; quic-go reports no such change, so
// followDoQMoves moves the count when a new connection asks to be admitted, the only place the share is checked. A
// connection that moves onto an address over its share is not closed: nothing already accepted is evicted. remote is
// nil until the accept loop takes the connection. Its address cannot change before then: a server processes no 1-RTT
// packet before the handshake completes (RFC 9001 5.7), and quic-go switches the path only on a validated 1-RTT packet.
type doqShare struct {
	mu     sync.Mutex
	addr   netip.Addr        // where the connection is counted
	remote func() netip.Addr // the connection's current address
	closed bool              // the count has been given back; a later follow must not move it
}

type doqShareKey struct{}

// shareOf is the connection's doqShare; admitDoQ put it in the context every accepted connection's context derives from.
// It is nil for a connection admitted from a refused address, which holds no share.
func shareOf(conn *quic.Conn) *doqShare {
	share, _ := conn.Context().Value(doqShareKey{}).(*doqShare)
	return share
}

func (s *doqShare) accepted(conn *quic.Conn) {
	s.mu.Lock()
	s.remote = func() netip.Addr { return addrKey(addrPortOf(conn.RemoteAddr()).Addr()) }
	s.mu.Unlock()
}

// follow moves the count to the connection's current address.
func (s *doqShare) follow(l *addrLimit) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.remote == nil || s.closed {
		return
	}
	if now := s.remote(); now != s.addr {
		l.move(s.addr, now)
		s.addr = now
	}
}

func (s *doqShare) release(l *addrLimit) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	l.release(s.addr)
}

// followDoQMoves moves each open DoQ connection's count to the address it is on now.
func (g *gateway) followDoQMoves() {
	g.mu.Lock()
	shares := slices.Collect(maps.Keys(g.doqShares))
	g.mu.Unlock()
	for _, s := range shares {
		s.follow(&g.doqAddrs)
	}
}

func (g *gateway) serveQUICConn(conn *quic.Conn) {
	defer g.wg.Done()
	defer func() { _ = conn.CloseWithError(doqNoError, "") }()
	// A deny served from now on ends the connection, also one that opens no stream; the address is read at each check, as
	// doqDenied reads it. One denied between admission and now is ended here.
	hangUp := func() { _ = conn.CloseWithError(doqRequestCancelled, "") }
	unwatch, denied := g.watchPeer(func() netip.Addr { return addrPortOf(conn.RemoteAddr()).Addr() }, hangUp)
	defer unwatch()
	if denied {
		hangUp()
		return
	}
	local := addrPortOf(conn.LocalAddr())
	var resolving idleGroup // the queries the ACL let through, until each is answered
	// A refused client's connection ends once it is told so and its earlier queries are answered. Closing drops what is
	// unsent, and quic-go does not say when a stream is delivered: hence the wait. A client allowed again meanwhile keeps
	// its connection until it is refused again.
	var ending atomic.Bool
	endRefused := func() {
		if !ending.CompareAndSwap(false, true) {
			return
		}
		go func() {
			for {
				resolving.Wait()
				select {
				case <-time.After(g.doqLinger):
				case <-conn.Context().Done():
					return
				}
				ending.Store(false) // before the lookup: a refusal from here on starts a wait of its own
				if g.acl.Lookup(addrKey(addrPortOf(conn.RemoteAddr()).Addr())) != ACLRefuse {
					return
				}
				if !resolving.busy() {
					_ = conn.CloseWithError(doqNoError, "")
					return
				}
				if !ending.CompareAndSwap(false, true) { // that later refusal waits for them
					return
				}
			}
		}()
	}
	for {
		s, err := conn.AcceptStream(g.ctx)
		if err != nil {
			return
		}
		g.wg.Add(1)
		go g.serveDoQStream(conn, s, local, &resolving, endRefused)
	}
}

// doqDenied reports whether the ACL denies the connection's current address. RemoteAddr moves when the path migrates,
// so the address is read at each check, not once at admission.
func (g *gateway) doqDenied(conn *quic.Conn) bool {
	return g.acl.Lookup(addrPortOf(conn.RemoteAddr()).Addr().Unmap().WithZone("")) == ACLDrop
}

// doqHangUp resets the stream and closes its connection. The admission slot is held until the connection's context
// ends, so a stream reset alone would keep the slot.
func doqHangUp(conn *quic.Conn, s *quic.Stream) {
	reset(s, doqRequestCancelled)
	_ = conn.CloseWithError(doqRequestCancelled, "")
}

// serveDoQStream answers one query stream. A malformed stream is reset with DOQ_PROTOCOL_ERROR and the connection
// carries on, unless the ACL refuses its current address: any stream from there calls endRefused. A query it lets
// through is counted in resolving until it is answered. A non-zero Message ID, or an edns-tcp-keepalive option, closes
// the connection (RFC 9250 4.3.3 lists the first as a protocol error to be answered with CONNECTION_CLOSE and
// DOQ_PROTOCOL_ERROR, 5.5.2 the second). An ACL deny of the connection's current address closes it whatever the stream
// holds, before the stream is parsed.
func (g *gateway) serveDoQStream(conn *quic.Conn, s *quic.Stream, local netip.AddrPort, resolving *idleGroup, endRefused func()) {
	defer g.wg.Done()
	// A denied address is refused before the read too, so its stream holds no read budget.
	if g.doqDenied(conn) {
		doqHangUp(conn, s)
		return
	}
	// A query that never finishes must not keep a stream slot for a raised --timeout. The read stops at the Unbound
	// wait or the handshake budget, whichever is shorter. Only the query read is bounded: Unbound still has g.timeout.
	_ = s.SetReadDeadline(time.Now().Add(min(g.timeout, g.handshake)))
	wire, err := readDoQQuery(s)
	// The connection's current path, read once the read ends. A path change during the read is judged here, before the
	// stream is parsed or dropped as malformed.
	src, dst := proxyEndpoints(addrPortOf(conn.RemoteAddr()), local)
	switch g.acl.Lookup(src.Addr()) {
	case ACLDrop:
		doqHangUp(conn, s)
		return
	case ACLRefuse:
		defer endRefused()
	}
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			reset(s, doqRequestCancelled) // the read only hit its deadline
		} else {
			reset(s, doqProtocolError)
		}
		return
	}
	if len(wire) >= 2 && wire[0]|wire[1] != 0 {
		_ = conn.CloseWithError(doqProtocolError, "Message ID must be 0")
		return
	}
	if hasTCPKeepalive(wire) {
		_ = conn.CloseWithError(doqProtocolError, "edns-tcp-keepalive is not allowed")
		return
	}
	resolving.Add(1) // before the ACL is asked: once it refuses the client, every query it let through is counted
	disp, reply := g.screen(src.Addr(), dst.Addr(), false, false, wire)
	if disp != toDecider {
		resolving.Done()
	}
	release := func() {} // what a decided query holds of the shared in-flight cap
	switch disp {
	case discard:
		reset(s, doqProtocolError)
		return
	case hangUp:
		doqHangUp(conn, s)
		return
	case toDecider:
		if g.doqLetThrough != nil {
			g.doqLetThrough()
		}
		defer resolving.Done()
		// RFC 9250 4.2.1: "When forwarding a DNS message from DoQ over another transport, a DNS Message ID MUST be
		// generated according to the rules of the protocol that is in use."
		binary.BigEndian.PutUint16(wire, uint16(1+rand.IntN(65535)))
		fwd := func(ctx context.Context, q []byte) []byte { return g.up.exchangeUDPThenTCP(ctx, src, dst, q) }
		qctx, stopQuery := doqQueryContext(g.ctx, s.Context())
		defer stopQuery()
		// The share and the place are held until the reply is written or the stream ends: a reply waiting for the
		// client to read it is still one of the client's queries.
		if held, admitted := g.holdMux(src.Addr()); !admitted {
			reply = buildServfail(wire) // over the shared in-flight cap
		} else {
			release = held
			defer release()
			if reply = g.resolve(qctx, src.Addr(), local.Addr(), clientDoQ, wire, fwd); reply == nil {
				release()
				reset(s, doqRequestCancelled) // the decider dropped the query
				return
			}
		}
	}
	if len(reply) >= 2 {
		binary.BigEndian.PutUint16(reply, 0) // and a DoQ client gets Message ID 0 back
	}
	_ = s.SetWriteDeadline(time.Now().Add(g.tcpIdle))
	if _, err := s.Write(binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(reply)), uint16(len(reply)))); err != nil {
		reset(s, doqInternalError)
		return
	}
	if _, err := s.Write(reply); err != nil {
		reset(s, doqInternalError)
		return
	}
	// Given back once the reply is written, before the FIN.
	release()
	_ = s.Close() // the FIN RFC 9250 4.2 requires after the last response
}

// errDoQExtraBytes is readDoQQuery's error for a message followed by another byte, or by no FIN.
var errDoQExtraBytes = errors.New("DoQ stream carries more than one message or is not finished")

// readDoQQuery reads one length-prefixed message and then the FIN that must follow it. The buffer grows with the
// data that arrives, not with the length the peer claims. A deadline before the message is complete is
// os.ErrDeadlineExceeded, so the caller resets with DOQ_REQUEST_CANCELLED. A short message, extra bytes, or a
// missing FIN (a deadline once the message is complete and only the FIN is absent counts as that) is some
// other error, and the caller resets with DOQ_PROTOCOL_ERROR.
func readDoQQuery(s io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(s, size[:]); err != nil {
		return nil, err
	}
	var msg bytes.Buffer
	if _, err := io.CopyN(&msg, s, int64(binary.BigEndian.Uint16(size[:]))); err != nil {
		return nil, err
	}
	var extra [1]byte
	if n, err := s.Read(extra[:]); n == 0 && err == io.EOF {
		return msg.Bytes(), nil
	}
	return nil, errDoQExtraBytes
}

func reset(s *quic.Stream, code quic.StreamErrorCode) {
	s.CancelRead(code)
	s.CancelWrite(code)
}
