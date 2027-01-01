// Package forward is pfB-DNS's forwarder (#4298): upstream clients over UDP, TCP, DoT, DoH (HTTP/3 or HTTP/2) and DoQ, routes
// with health and failover, bootstrap resolution of upstreams named by host, and the reply cache. It never sends a query in
// plaintext over a route the user asked to encrypt.
package forward

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
)

// Transport is how a Server is asked.
type Transport string

const (
	UDP  Transport = "udp" // plain DNS: UDP, asked again over TCP when the reply is truncated
	TCP  Transport = "tcp"
	DoT  Transport = "dot"
	DoH3 Transport = "doh3"
	DoH2 Transport = "doh2"
	DoH  Transport = "doh"  // Encrypted (DoH): DoH3, then DoH2 (#4410)
	Auto Transport = "auto" // Encrypted (Auto): DoQ, then DoH3, then DoH2, then DoT (#4410)
	DoQ  Transport = "doq"
	ODoH Transport = "odoh"
)

// Encrypted is whether t never carries a query in plaintext.
func (t Transport) Encrypted() bool {
	return slices.Contains([]Transport{DoT, DoH3, DoH2, DoH, Auto, DoQ, ODoH}, t)
}

// order is the transports a server of t is asked over, in turn: a server keeps the first that answers until it fails (#4410).
func (t Transport) order() []Transport {
	switch t {
	case Auto:
		return []Transport{DoQ, DoH3, DoH2, DoT}
	case DoH:
		return []Transport{DoH3, DoH2}
	}
	return []Transport{t}
}

// defaultPort is t's port when a Server names none.
func (t Transport) defaultPort() uint16 {
	switch t {
	case DoT, DoQ:
		return 853
	case DoH, DoH3, DoH2, ODoH:
		return 443
	case Auto:
		return 0 // each transport's own
	}
	return 53
}

// Server is one upstream: its address, or only its host name, which the bootstrap resolves (Addr's address invalid).
type Server struct {
	Transport Transport
	Addr      netip.AddrPort // a port of 0 is the transport's own
	Host      string         // the TLS name (SNI, verification); "" verifies the address itself
	DoHPort   uint16         // DoH's port when it is not the others' (a custom row's host:port); 0: Addr's
	RelayURL  string         // ODoH relay, an HTTPS endpoint
}

// String names s in a log line or a notice.
func (s Server) String() string {
	if s.Transport == ODoH {
		if relay, err := dnslisten.ODoHRelay(s.RelayURL); err == nil {
			return "odoh://" + s.Host + " via " + relay.String()
		}
	}
	at := s.Host
	if s.DoHPort != 0 {
		at += ":" + strconv.Itoa(int(s.DoHPort))
	}
	if s.Addr.Addr().IsValid() {
		e := s.endpoint(s.Addr.Addr())
		if e.Port() == 0 && s.DoHPort != 0 { // Encrypted (Auto): DoH's port, the others' being their own
			e = netip.AddrPortFrom(e.Addr(), s.DoHPort)
		}
		at = e.String()
		if e.Port() == 0 {
			at = s.Addr.Addr().String()
		}
		if s.Host != "" {
			at += "#" + s.Host
		}
	}
	return string(s.Transport) + "://" + at
}

func (s Server) endpoint(a netip.Addr) netip.AddrPort {
	port := s.Addr.Port()
	if (s.Transport == DoH || s.Transport == DoH3 || s.Transport == DoH2) && s.DoHPort != 0 {
		port = s.DoHPort
	}
	if port == 0 {
		port = s.Transport.defaultPort()
	}
	return netip.AddrPortFrom(a, port)
}

// tlsName is what the certificate must name: the host, else the address.
func (s Server) tlsName(a netip.Addr) string {
	if s.Host != "" {
		return s.Host
	}
	return a.String()
}

// client asks one upstream endpoint.
type client interface {
	exchange(ctx context.Context, wire []byte) ([]byte, error)
	close()
}

var errMismatch = errors.New("the reply does not answer the query")

// matches is whether reply answers query: a response, same id, its one question the query's (the name under ASCII folding, RFC 4343).
func matches(query, reply []byte) bool {
	if len(reply) < 12 || reply[2]&0x80 == 0 || !bytes.Equal(query[:2], reply[:2]) {
		return false
	}
	n := questionEnd(query)
	return n > 0 && len(reply) >= n && binary.BigEndian.Uint16(reply[4:6]) == 1 && foldASCII(query[12:n-4]) == foldASCII(reply[12:n-4]) &&
		bytes.Equal(query[n-4:n], reply[n-4:n])
}

// QuestionlessAnswer is whether reply, a response under the query's id, answers it with no question: a bare error (FORMERR,
// NOTIMP, ...) or a truncated reply, which servers send without the question. Plain UDP takes these, where waiting past them
// costs the whole timeout; a stream transport needs the question (matches), and a mismatch there fails at once.
func QuestionlessAnswer(reply []byte) bool {
	return len(reply) >= 12 && binary.BigEndian.Uint16(reply[4:6]) == 0 && (reply[3]&0x0f != 0 || reply[2]&0x02 != 0)
}

// foldASCII is b with A-Z in lower case and every other byte as it is: DNS names fold in ASCII only (RFC 4343).
func foldASCII(b []byte) string {
	out := []byte(string(b))
	for i, c := range out {
		if 'A' <= c && c <= 'Z' {
			out[i] = c + 'a' - 'A'
		}
	}
	return string(out)
}

// questionEnd is the offset after the one question of wire, or 0.
func questionEnd(wire []byte) int {
	if len(wire) < 12 || binary.BigEndian.Uint16(wire[4:6]) != 1 {
		return 0
	}
	i := 12
	for i < len(wire) {
		l := int(wire[i])
		if l == 0 {
			i++
			break
		}
		if l&0xc0 != 0 {
			return 0
		}
		i += 1 + l
	}
	if i+4 > len(wire) {
		return 0
	}
	return i + 4
}

func deadline(ctx context.Context, timeout time.Duration) time.Time {
	d := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(d) {
		return dl
	}
	return d
}

// --- UDP and TCP ---

type udpClient struct {
	at        netip.AddrPort
	timeout   time.Duration
	tcp       *streamClient                                    // a truncated reply is asked again here
	afterFunc func(context.Context, func()) (stop func() bool) // context.AfterFunc; a test's own order
}

// exchange asks under an id of its own (crypto/rand), not the client's, and answers under the client's.
func (c *udpClient) exchange(ctx context.Context, query []byte) ([]byte, error) {
	if len(query) < 2 {
		return nil, errMismatch
	}
	wire := bytes.Clone(query)
	_, _ = rand.Read(wire[:2])
	reply, err := c.ask(ctx, wire)
	if err != nil {
		return nil, err
	}
	copy(reply, query[:2])
	return reply, nil
}

func (c *udpClient) ask(ctx context.Context, wire []byte) ([]byte, error) {
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(c.at))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline(ctx, c.timeout)) // before the AfterFunc: else it can undo a cancellation that came first (#4423)
	stop := c.afterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		// anything else is spoofed or late: keep reading until the deadline
		if r := buf[:n]; matches(wire, r) || QuestionlessAnswer(r) && r[2]&0x80 != 0 && bytes.Equal(wire[:2], r[:2]) {
			if buf[2]&0x02 != 0 {
				return c.tcp.exchange(ctx, wire)
			}
			return append([]byte(nil), buf[:n]...), nil
		}
	}
}

func (c *udpClient) close() { c.tcp.close() }

// streamClient is DNS over a byte stream (TCP, or TLS for DoT): idle connections are kept for the next query, one query at a time each.
type streamClient struct {
	at        netip.AddrPort
	tls       *tls.Config // nil: plain TCP
	timeout   time.Duration
	idle      chan net.Conn
	afterFunc func(context.Context, func()) (stop func() bool) // context.AfterFunc; a test's own order
}

func newStream(at netip.AddrPort, conf *tls.Config, timeout time.Duration) *streamClient {
	return &streamClient{at: at, tls: conf, timeout: timeout, idle: make(chan net.Conn, 4), afterFunc: context.AfterFunc}
}

func (c *streamClient) dial(ctx context.Context) (net.Conn, error) {
	d := net.Dialer{Timeout: c.timeout}
	if c.tls == nil {
		return d.DialContext(ctx, "tcp", c.at.String())
	}
	td := tls.Dialer{NetDialer: &d, Config: c.tls}
	return td.DialContext(ctx, "tcp", c.at.String())
}

func (c *streamClient) exchange(ctx context.Context, wire []byte) ([]byte, error) {
	idle := c.idle
	for {
		var conn net.Conn
		reused := false
		select {
		case conn = <-idle:
			reused = true
		default:
			var err error
			if conn, err = c.dial(ctx); err != nil {
				return nil, err
			}
		}
		reply, err := c.try(ctx, conn, wire)
		if err == nil {
			select {
			case c.idle <- conn:
			default:
				_ = conn.Close()
			}
			return reply, nil
		}
		_ = conn.Close()
		if !reused || ctx.Err() != nil {
			return nil, err
		}
		c.close() // most likely the server closed it, and the other kept ones too: dial
		idle = nil
	}
}

func (c *streamClient) try(ctx context.Context, conn net.Conn, wire []byte) ([]byte, error) {
	_ = conn.SetDeadline(deadline(ctx, c.timeout)) // before the AfterFunc: else it can undo a cancellation that came first (#4423)
	stop := c.afterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	frame := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(wire)), uint16(len(wire)))
	if _, err := conn.Write(append(frame, wire...)); err != nil {
		return nil, err
	}
	reply, err := readFrame(conn)
	if err != nil {
		return nil, err
	}
	if !matches(wire, reply) {
		return nil, errMismatch
	}
	return reply, nil
}

func readFrame(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	reply := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(r, reply); err != nil {
		return nil, err
	}
	return reply, nil
}

func (c *streamClient) close() {
	for {
		select {
		case conn := <-c.idle:
			_ = conn.Close()
		default:
			return
		}
	}
}

// --- DoH ---

// dohClient is RFC 8484 POST over HTTP/3 (DoH3) or HTTP/2 (DoH2), never another version.
type dohClient struct {
	url     string
	timeout time.Duration
	hc      *http.Client
	h2      bool
}

func newDoH(s Server, at netip.AddrPort, conf *tls.Config, timeout time.Duration) *dohClient {
	host := s.Host
	if host == "" {
		host = at.Addr().String()
		if at.Addr().Is6() {
			host = "[" + host + "]"
		}
	}
	if at.Port() != 443 {
		host = net.JoinHostPort(host, strconv.Itoa(int(at.Port())))
		if s.Host == "" && at.Addr().Is6() {
			host = net.JoinHostPort(at.Addr().String(), strconv.Itoa(int(at.Port())))
		}
	}
	c := &dohClient{url: "https://" + host + "/dns-query", timeout: timeout, h2: s.Transport == DoH2,
		// No redirect is followed: one to http:// would send the query without TLS (#5759).
		hc: &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if c.h2 {
		dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", at.String())
		}
		h2conf := conf.Clone()
		h2conf.NextProtos = []string{"h2"}
		c.hc.Transport = &http.Transport{DialContext: dial, TLSClientConfig: h2conf, ForceAttemptHTTP2: true,
			MaxIdleConnsPerHost: 4, IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: timeout}
		return c
	}
	c.hc.Transport = &http3.Transport{TLSClientConfig: conf.Clone(),
		Dial: func(ctx context.Context, _ string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
			return quic.DialAddr(ctx, at.String(), tc, qc)
		}}
	return c
}

func (c *dohClient) exchange(ctx context.Context, wire []byte) ([]byte, error) {
	ctx, cancel := context.WithDeadline(ctx, deadline(ctx, c.timeout))
	defer cancel()
	body := append([]byte(nil), wire...)
	binary.BigEndian.PutUint16(body, 0) // RFC 8484 4.1: id 0, for HTTP caches
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if c.h2 && resp.ProtoMajor != 2 {
		return nil, fmt.Errorf("the server answered over %s, not HTTP/2", resp.Proto)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	reply, err := io.ReadAll(io.LimitReader(resp.Body, 65536)) // one byte over the longest DNS message
	if err != nil {
		return nil, err
	}
	if len(reply) > 65535 {
		return nil, errors.New("the reply is longer than a DNS message can be")
	}
	if len(reply) >= 2 {
		copy(reply, wire[:2])
	}
	if !matches(wire, reply) {
		return nil, errMismatch
	}
	return reply, nil
}

func (c *dohClient) close() {
	c.hc.CloseIdleConnections()
	if t, ok := c.hc.Transport.(*http3.Transport); ok {
		_ = t.Close()
	}
}

// --- DoQ ---

// doqClient is RFC 9250: one QUIC connection, kept, and one stream per query.
type doqClient struct {
	at        netip.AddrPort
	tls       *tls.Config
	timeout   time.Duration
	afterFunc func(time.Duration, func()) *time.Timer // time.AfterFunc; a test's own timer

	mu   sync.Mutex
	conn *quic.Conn
}

// connection is the kept connection, else a new one; full is a connection whose server grants no more streams, replaced and
// closed once the queries it carries are over (each lasts at most the timeout).
func (c *doqClient) connection(ctx context.Context, full *quic.Conn) (*quic.Conn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil && c.conn != full && c.conn.Context().Err() == nil {
		return c.conn, nil
	}
	if full != nil && c.conn == full {
		c.afterFunc(c.timeout, func() { _ = full.CloseWithError(0, "") })
		c.conn = nil
	}
	conf := c.tls.Clone()
	conf.NextProtos = []string{"doq"}
	dctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	conn, err := quic.DialAddr(dctx, c.at.String(), conf, &quic.Config{KeepAlivePeriod: 20 * time.Second, MaxIdleTimeout: 60 * time.Second})
	if err != nil {
		return nil, err
	}
	c.conn = conn
	return conn, nil
}

func (c *doqClient) exchange(ctx context.Context, wire []byte) ([]byte, error) {
	conn, err := c.connection(ctx, nil)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithDeadline(ctx, deadline(ctx, c.timeout))
	defer cancel()
	s, err := conn.OpenStream()
	if errors.As(err, new(*quic.StreamLimitReachedError)) {
		if conn, err = c.connection(ctx, conn); err != nil {
			return nil, err
		}
		s, err = conn.OpenStreamSync(ctx)
	}
	if err != nil {
		if ctx.Err() == nil { // the query's own time running out says nothing about the connection the others use
			c.drop(conn)
		}
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { s.CancelRead(0); s.CancelWrite(0) })
	defer stop()
	msg := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(wire)), uint16(len(wire)))
	msg = append(msg, wire...)
	binary.BigEndian.PutUint16(msg[2:], 0) // RFC 9250 4.2.1: id 0
	if _, err := s.Write(msg); err != nil {
		return nil, err
	}
	_ = s.Close()
	reply, err := readFrame(s)
	if err != nil {
		return nil, err
	}
	if len(reply) >= 2 {
		copy(reply, wire[:2])
	}
	if !matches(wire, reply) {
		return nil, errMismatch
	}
	return reply, nil
}

func (c *doqClient) drop(conn *quic.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == conn {
		_ = conn.CloseWithError(0, "")
		c.conn = nil
	}
}

func (c *doqClient) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		_ = c.conn.CloseWithError(0, "")
		c.conn = nil
	}
}

// newClient is the client of s at the address a; roots nil are the system's certificate authorities.
func newClient(s Server, a netip.Addr, timeout time.Duration, conf *tls.Config) client {
	at := s.endpoint(a)
	if s.Transport.Encrypted() {
		conf = conf.Clone()
		conf.ServerName = s.tlsName(a)
	}
	switch s.Transport {
	case ODoH:
		return nil // the ODoH pair is made by the upstream, with its bootstrap resolver
	case TCP:
		return newStream(at, nil, timeout)
	case DoT:
		return newStream(at, conf, timeout)
	case DoH3, DoH2:
		return newDoH(s, at, conf, timeout)
	case DoQ:
		return &doqClient{at: at, tls: conf, timeout: timeout, afterFunc: time.AfterFunc}
	}
	return &udpClient{at: at, timeout: timeout, tcp: newStream(netip.AddrPortFrom(a, at.Port()), nil, timeout), afterFunc: context.AfterFunc}
}
