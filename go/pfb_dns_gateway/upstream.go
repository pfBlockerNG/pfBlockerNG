package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
)

// proxyEndpoints returns (client, local) as one IP family for the PROXYv2 header: IPv4-mapped IPv6 becomes IPv4,
// scope ids go, and a local address of the other family (a dual-stack wildcard) becomes the client family's
// unspecified address with port 0.
func proxyEndpoints(client, local netip.AddrPort) (src, dst netip.AddrPort) {
	src = netip.AddrPortFrom(client.Addr().Unmap().WithZone(""), client.Port())
	dst = netip.AddrPortFrom(local.Addr().Unmap().WithZone(""), local.Port())
	if src.Addr().Is4() != dst.Addr().Is4() {
		unspecified := netip.IPv6Unspecified()
		if src.Addr().Is4() {
			unspecified = netip.IPv4Unspecified()
		}
		dst = netip.AddrPortFrom(unspecified, 0)
	}
	return src, dst
}

var errMixedFamilies = errors.New("PROXYv2 header needs both addresses in one family")

// proxyHeader is the PROXYv2 header announcing that src (the real client) reached dst, over TCP or UDP.
func proxyHeader(src, dst netip.AddrPort, tcp bool) ([]byte, error) {
	if src.Addr().Is4() != dst.Addr().Is4() {
		return nil, errMixedFamilies
	}
	var from, to net.Addr
	if tcp {
		from, to = net.TCPAddrFromAddrPort(src), net.TCPAddrFromAddrPort(dst)
	} else {
		from, to = net.UDPAddrFromAddrPort(src), net.UDPAddrFromAddrPort(dst)
	}
	return proxyproto.HeaderProxyFromAddrs(2, from, to).Format()
}

// upstream is Unbound's PROXY-protocol port. Every method answers nil for "no reply": silence, an error, or ctx ending.
type upstream struct {
	addr      string
	timeout   time.Duration // per exchange
	tcpShares addrShares    // what each client address has of the TCP connections
}

func newUpstream(addr string, timeout time.Duration) *upstream {
	return &upstream{addr: addr, timeout: timeout}
}

var datagrams = sync.Pool{New: func() any { b := make([]byte, 65535); return &b }}

// interrupt makes blocked I/O on conn fail as soon as ctx ends; call stop when done.
func interrupt(ctx context.Context, conn net.Conn) (stop func() bool) {
	return context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
}

// Largest UDP payload one datagram can carry. IPv4's total length includes a 20-byte header; IPv6's payload
// length does not include its 40-byte header. Both include the 8-byte UDP header.
const (
	udpPayloadMax4 = 65535 - 20 - 8
	udpPayloadMax6 = 65535 - 8
)

// exchangeUDP sends header+wire from a fresh connected socket and returns the first reply to the query (udpReplyFor);
// anything else is ignored.
func (u *upstream) exchangeUDP(ctx context.Context, header, wire []byte) []byte {
	reply, _ := u.exchangeUDPResult(ctx, header, wire)
	return reply
}

// exchangeUDPResult is exchangeUDP plus whether the datagram could not be sent because it was too long.
// A dial failure or any other write error is no reply, not "too long".
func (u *upstream) exchangeUDPResult(ctx context.Context, header, wire []byte) (reply []byte, tooLong bool) {
	if udpDatagramTooLong(u.addr, header, wire) {
		return nil, true
	}
	if len(wire) < dnsHeaderLen {
		return nil, false
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "udp", u.addr)
	if err != nil {
		return nil, false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(u.timeout)) // before interrupt(): a cancel must not be overwritten
	defer interrupt(ctx, conn)()
	if _, err := conn.Write(slices.Concat(header, wire)); err != nil {
		return nil, errors.Is(err, syscall.EMSGSIZE)
	}
	var question upstreamQuestion
	ok := question.read(wire)
	buf := datagrams.Get().(*[]byte)
	defer datagrams.Put(buf)
	for {
		n, err := conn.Read(*buf)
		if err != nil {
			return nil, false
		}
		if udpReplyFor(wire, (*buf)[:n], &question, ok) {
			return bytes.Clone((*buf)[:n]), false
		}
	}
}

func udpPayloadMax(addr string) int {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return udpPayloadMax4
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Is4() || ip.Is4In6() {
		return udpPayloadMax4
	}
	return udpPayloadMax6
}

func udpDatagramTooLong(addr string, header, wire []byte) bool {
	maxPayload := udpPayloadMax(addr)
	return len(header) > maxPayload || len(wire) > maxPayload-len(header)
}

const dnsHeaderLen = 12 // RFC 1035 4.1.1

// upstreamQuestion keeps label boundaries and every label octet (RFC 2181 section 11), folding only ASCII name content.
// Text-name parsers may reject legal labels such as "a.b"; that is not a malformed DNS question.
type upstreamQuestion struct {
	name       [255]byte
	length     uint16
	typ, class uint16
}

func (q *upstreamQuestion) read(wire []byte) bool {
	if len(wire) < dnsHeaderLen || binary.BigEndian.Uint16(wire[4:]) == 0 {
		return false
	}
	pos, end, size, hops := dnsHeaderLen, 0, 0, 0
	for {
		if pos >= len(wire) {
			return false
		}
		n := int(wire[pos])
		switch n & 0xc0 {
		case 0xc0:
			if pos+1 >= len(wire) {
				return false
			}
			target := (n&0x3f)<<8 | int(wire[pos+1])
			// RFC 1035 pointers refer to prior name data, never the header. Bound pointer-only chains as dnswire.py does.
			hops++
			if target < dnsHeaderLen || target >= pos || hops > 127 {
				return false
			}
			if end == 0 {
				end = pos + 2
			}
			pos = target
		case 0:
			pos++
			if n == 0 {
				q.name[size] = 0
				q.length = uint16(size + 1)
				if end == 0 {
					end = pos
				}
				if end+4 > len(wire) {
					return false
				}
				q.typ = binary.BigEndian.Uint16(wire[end:])
				q.class = binary.BigEndian.Uint16(wire[end+2:])
				return true
			}
			if pos+n > len(wire) || size+1+n >= len(q.name) {
				return false
			}
			q.name[size] = byte(n)
			size++
			for _, c := range wire[pos : pos+n] {
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				q.name[size] = c
				size++
			}
			pos += n
		default:
			return false
		}
	}
}

// udpReplyFor requires a whole header, the query ID and QR. Questionless errors (including Unbound's bare FORMERR and
// NOTIMP) and truncated replies need no question. Otherwise decoded labels, type and class must match; an unreadable
// question counts only as the original bytes echoed back, not as an arbitrary error reply.
func udpReplyFor(query, reply []byte, question *upstreamQuestion, ok bool) bool {
	if len(query) < dnsHeaderLen || len(reply) < dnsHeaderLen || reply[0] != query[0] || reply[1] != query[1] || reply[2]&0x80 == 0 {
		return false
	}
	if binary.BigEndian.Uint16(reply[4:]) == 0 {
		return reply[3]&0x0f != 0 || truncated(reply)
	}
	var got upstreamQuestion
	if !got.read(reply) {
		return truncated(reply) || bytes.Equal(reply[dnsHeaderLen:], query[dnsHeaderLen:])
	}
	return ok && got == *question
}

// truncated reports whether reply is Unbound's answer with TC set, which a client of a size-limited UDP exchange
// must ask for again over TCP.
func truncated(reply []byte) bool { return len(reply) >= 3 && reply[2]&0x02 != 0 }

// exchangeUDPThenTCP asks over UDP. UDP is skipped when header+wire cannot be one datagram. A truncated reply, or a
// write refused because the datagram was too long, is asked again over TCP behind a header of its own. Any other UDP
// failure is no reply. All of it, the wait for a place included, ends after two timeouts: the decider waits no longer.
func (u *upstream) exchangeUDPThenTCP(ctx context.Context, src, dst netip.AddrPort, wire []byte) []byte {
	ctx, cancel := context.WithTimeout(ctx, 2*u.timeout)
	defer cancel()
	header, err := proxyHeader(src, dst, false)
	if err != nil {
		return nil
	}
	reply, tooLong := u.exchangeUDPResult(ctx, header, wire)
	if !tooLong && !truncated(reply) {
		return reply
	}
	return u.exchangeTCP(ctx, src, dst, wire)
}

// exchangeTCP sends one query on a TCP connection of its own, closed once the reply is in: Unbound counts each one against
// its few slots. An address over its share of them waits for one of its own to end, as long as ctx lasts.
func (u *upstream) exchangeTCP(ctx context.Context, src, dst netip.AddrPort, wire []byte) []byte {
	header, err := proxyHeader(src, dst, true)
	if err != nil {
		return nil
	}
	release, ok := u.tcpShares.take(ctx, src.Addr())
	if !ok {
		return nil
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, u.timeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", u.addr)
	if err != nil {
		return nil
	}
	defer conn.Close()
	defer interrupt(ctx, conn)()
	if _, err := conn.Write(slices.Concat(header, binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire)); err != nil {
		return nil
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil
	}
	reply := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil
	}
	if len(wire) < 2 || len(reply) < 2 || reply[0] != wire[0] || reply[1] != wire[1] {
		return nil
	}
	return reply
}

// maxUpstreamTCPPerAddr is the upstream TCP connections one client address has open at once: the queries one TCP or DoT
// connection has in flight, and under half of Unbound's default 10 slots per thread.
const maxUpstreamTCPPerAddr = 4

// addrShares limits what one address holds at once to maxUpstreamTCPPerAddr places. Unlike addrLimit it makes the next one
// wait. An address has an entry while it holds a place or waits for one.
type addrShares struct {
	mu    sync.Mutex
	addrs map[netip.Addr]*addrShare
}

type addrShare struct {
	places chan struct{}
	users  int // holders and waiters; guarded by addrShares.mu
}

// take waits for a place of a, first come first served; false means ctx ended first. release gives the place back.
func (l *addrShares) take(ctx context.Context, a netip.Addr) (release func(), ok bool) {
	l.mu.Lock()
	s := l.addrs[a]
	if s == nil {
		if l.addrs == nil {
			l.addrs = map[netip.Addr]*addrShare{}
		}
		s = &addrShare{places: make(chan struct{}, maxUpstreamTCPPerAddr)}
		l.addrs[a] = s
	}
	s.users++
	l.mu.Unlock()
	leave := func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if s.users--; s.users == 0 {
			delete(l.addrs, a)
		}
	}
	select {
	case s.places <- struct{}{}:
		return func() { <-s.places; leave() }, true
	case <-ctx.Done():
		leave()
		return nil, false
	}
}
