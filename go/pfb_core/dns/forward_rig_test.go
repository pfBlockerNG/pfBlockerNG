package dns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/dns/dnsmessage"
)

// The forwarder's test rig (#4298): in-process upstreams for every transport, a clock the test moves by hand, and a
// certificate for upstream.test and 127.0.0.1 signed by a CA the clients are given.

// fwdHit is one query an upstream received.
type fwdHit struct {
	wire               []byte
	from               string // the client's address
	proto              int    // DoH: the HTTP major version
	method, ctype, uri string // DoH: the request's method, Content-Type and path
}

func fwdHits() chan fwdHit { return make(chan fwdHit, 256) }

// recvHit is the next query the upstream received.
func recvHit(t *testing.T, hits <-chan fwdHit) fwdHit {
	t.Helper()
	select {
	case h := <-hits:
		return h
	case <-time.After(watchdog):
		t.Fatal("STUCK/ENVIRONMENT: the upstream never received the query")
		return fwdHit{}
	}
}

// fwdPKI is a server config for upstream.test and 127.0.0.1, and the roots that trust it.
func fwdPKI(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	ca := newPKI(t, nil, "forwarder test CA", true)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "upstream.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"upstream.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, ca.pool()
}

// fwdFakeClock moves only when the test advances it; timers due by then run in advance.
type fwdFakeClock struct {
	mu     sync.Mutex
	t      time.Time
	timers []*fwdFakeTimer
}

type fwdFakeTimer struct {
	at   time.Time
	f    func()
	done bool
}

func newFwdFakeClock() *fwdFakeClock { return &fwdFakeClock{t: time.Unix(1_000_000, 0)} }

func (c *fwdFakeClock) clock() fwdClock { return fwdClock{now: c.now, afterFunc: c.afterFunc} }

func (c *fwdFakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fwdFakeClock) afterFunc(d time.Duration, f func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	tm := &fwdFakeTimer{at: c.t.Add(d), f: f}
	c.timers = append(c.timers, tm)
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		stopped := !tm.done
		tm.done = true
		return stopped
	}
}

func (c *fwdFakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	var due []func()
	for _, tm := range c.timers {
		if !tm.done && !tm.at.After(c.t) {
			tm.done = true
			due = append(due, tm.f)
		}
	}
	c.mu.Unlock()
	for _, f := range due {
		f()
	}
}

const (
	fwdTestTimeout  = time.Hour // the attempt timeout; only the fake clock reaches it
	fwdTestCooldown = time.Minute
)

func fwdTestConfig(clk *fwdFakeClock, roots *x509.CertPool, boot *fwdBootstrap) *fwdConfig {
	return &fwdConfig{timeout: fwdTestTimeout, cooldown: fwdTestCooldown, clock: clk.clock(), tls: &tls.Config{RootCAs: roots}, boot: boot}
}

func fwdTestRoute(t *testing.T, cfg *fwdConfig, servers ...fwdServer) *fwdRoute {
	t.Helper()
	r, err := newFwdRoute(cfg, servers)
	if err != nil {
		t.Fatalf("newFwdRoute(%+v) = %v, want a route", servers, err)
	}
	t.Cleanup(r.close)
	return r
}

// fwdCtx is a query context the watchdog ends, so that a stuck exchange cannot outlive its test.
func fwdCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(t.Context(), watchdog)
	t.Cleanup(cancel)
	return ctx
}

type fwdResult struct {
	reply []byte
	err   error
}

func fwdAsync(ctx context.Context, r *fwdRoute, wire []byte) <-chan fwdResult {
	done := make(chan fwdResult, 1)
	go func() {
		reply, err := r.exchange(ctx, wire)
		done <- fwdResult{reply, err}
	}()
	return done
}

func fwdWait(t *testing.T, done <-chan fwdResult) fwdResult {
	t.Helper()
	select {
	case res := <-done:
		return res
	case <-time.After(watchdog):
		t.Fatal("STUCK/ENVIRONMENT: the exchange never returned")
		return fwdResult{}
	}
}

// mustAnswer is the route's reply to wire, failing the test on an error.
func mustAnswer(t *testing.T, ctx context.Context, r *fwdRoute, wire []byte) []byte {
	t.Helper()
	reply, err := r.exchange(ctx, wire)
	if ctx.Err() != nil {
		t.Fatalf("STUCK/ENVIRONMENT: the exchange outlived the watchdog: %v", err)
	}
	if err != nil {
		t.Fatalf("exchange = %v, want a reply", err)
	}
	return reply
}

// fwdAnswer answers q with one A record holding ip, echoing its ID and question.
func fwdAnswer(ip string) func(q []byte) []byte {
	a := netip.MustParseAddr(ip).As4()
	return func(q []byte) []byte {
		var m dnsmessage.Message
		if err := m.Unpack(q); err != nil || len(m.Questions) != 1 {
			return nil
		}
		m.Response, m.RecursionAvailable = true, true
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: a},
		}}
		out, err := m.Pack()
		if err != nil {
			return nil
		}
		return out
	}
}

// answerIP is the address of the reply's A record, after checking the reply carries want's ID and question.
func answerIP(t *testing.T, query, reply []byte) string {
	t.Helper()
	m := parseReply(t, reply)
	var q dnsmessage.Message
	if err := q.Unpack(query); err != nil {
		t.Fatal(err)
	}
	if m.ID != q.ID || len(m.Questions) != 1 || m.Questions[0] != q.Questions[0] {
		t.Fatalf("reply id %#x question %v, want id %#x question %v", m.ID, m.Questions, q.ID, q.Questions)
	}
	if len(m.Answers) != 1 {
		t.Fatalf("reply answers = %v, want one A record", m.Answers)
	}
	a, ok := m.Answers[0].Body.(*dnsmessage.AResource)
	if !ok {
		t.Fatalf("reply answer = %v, want an A record", m.Answers[0])
	}
	return netip.AddrFrom4(a.A).String()
}

// fwdFramed puts reply's message behind its 2-byte length; nil stays nil (no answer).
func fwdFramed(reply func([]byte) []byte) func([]byte) []byte {
	return func(q []byte) []byte {
		a := reply(q)
		if a == nil {
			return nil
		}
		return append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...)
	}
}

func fwdLoopback(t *testing.T, a net.Addr) netip.AddrPort {
	t.Helper()
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		t.Fatal(err)
	}
	return ap
}

// fwdUDPAndTCP is a UDP socket and a TCP listener on the same loopback port.
func fwdUDPAndTCP(t *testing.T) (*net.UDPConn, net.Listener) {
	t.Helper()
	for range 50 {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(fwdLoopback(t, pc.LocalAddr()).Port()))))
		if err == nil {
			return pc, ln
		}
		_ = pc.Close()
	}
	t.Fatal("no loopback port was free for both UDP and TCP")
	return nil, nil
}

// fwdServeUDP answers each datagram with the datagrams reply returns.
func fwdServeUDP(t *testing.T, pc *net.UDPConn, reply func(q []byte) [][]byte) chan fwdHit {
	hits := fwdHits()
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = pc.Close(); wg.Wait() })
	wg.Go(func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			q := slices.Clone(buf[:n])
			hits <- fwdHit{wire: q, from: from.String()}
			for _, d := range reply(q) {
				_, _ = pc.WriteToUDPAddrPort(d, from)
			}
		}
	})
	return hits
}

// fwdServeStream serves length-framed queries on each connection ln accepts, writing what raw returns. nil leaves the
// query unanswered; bytes that are not one whole frame are written and the connection is closed.
func fwdServeStream(t *testing.T, ln net.Listener, raw func(q []byte) []byte) chan fwdHit {
	hits := fwdHits()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			wg.Go(func() {
				defer conn.Close()
				for {
					var size [2]byte
					if _, err := io.ReadFull(conn, size[:]); err != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(size[:]))
					if _, err := io.ReadFull(conn, q); err != nil {
						return
					}
					hits <- fwdHit{wire: q, from: conn.RemoteAddr().String()}
					out := raw(q)
					if out == nil {
						_, _ = io.Copy(io.Discard, conn)
						return
					}
					if _, err := conn.Write(out); err != nil || len(out) < 2 || len(out) != 2+int(binary.BigEndian.Uint16(out)) {
						return
					}
				}
			})
		}
	})
	return hits
}

// fwdServeDoQ is a DoQ server on pc writing what raw returns on each query's stream, then FIN. nil leaves it unanswered.
func fwdServeDoQ(t *testing.T, pc net.PacketConn, serverTLS *tls.Config, raw func(q []byte) []byte) chan fwdHit {
	hits := fwdHits()
	conf := serverTLS.Clone()
	conf.NextProtos = []string{"doq"}
	ln, err := quic.Listen(pc, conf, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); _ = ln.Close(); _ = pc.Close(); wg.Wait() })
	wg.Go(func() {
		for {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			wg.Go(func() {
				defer conn.CloseWithError(0, "")
				for {
					s, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					wg.Go(func() {
						var size [2]byte
						if _, err := io.ReadFull(s, size[:]); err != nil {
							s.CancelRead(0)
							return
						}
						q := make([]byte, binary.BigEndian.Uint16(size[:]))
						if _, err := io.ReadFull(s, q); err != nil {
							return
						}
						hits <- fwdHit{wire: q, from: conn.RemoteAddr().String()}
						out := raw(q)
						if out == nil {
							select {
							case <-s.Context().Done():
							case <-ctx.Done():
							}
							return
						}
						_, _ = s.Write(out)
						_ = s.Close()
					})
				}
			})
		}
	})
	return hits
}

// fwdDoHHandler answers a DoH POST with reply's message; nil leaves it unanswered until the client goes.
func fwdDoHHandler(hits chan fwdHit, reply func([]byte) []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		hits <- fwdHit{wire: q, from: r.RemoteAddr, proto: r.ProtoMajor, method: r.Method, ctype: r.Header.Get("Content-Type"), uri: r.URL.Path}
		a := reply(q)
		if a == nil {
			<-r.Context().Done()
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(a)
	}
}

// fwdServeDoH2 serves h over HTTPS with HTTP/2 on ln.
func fwdServeDoH2(t *testing.T, ln net.Listener, serverTLS *tls.Config, h http.Handler) {
	s := httptest.NewUnstartedServer(h)
	_ = s.Listener.Close()
	s.Listener = ln
	s.EnableHTTP2 = true
	s.TLS = serverTLS.Clone()
	s.StartTLS()
	t.Cleanup(s.Close)
}

// fwdServeDoH3 serves h over HTTP/3 on pc.
func fwdServeDoH3(t *testing.T, pc net.PacketConn, serverTLS *tls.Config, h http.Handler) {
	s := &http3.Server{Handler: h, TLSConfig: http3.ConfigureTLSConfig(serverTLS.Clone())}
	var wg sync.WaitGroup
	wg.Go(func() { _ = s.Serve(pc) })
	t.Cleanup(func() { _ = s.Close(); _ = pc.Close(); wg.Wait() })
}

// fwdRig starts one upstream of a transport answering with reply (nil: never answers) and returns its server entry.
type fwdRig struct {
	name      string
	transport fwdTransport
	serve     func(t *testing.T, serverTLS *tls.Config, reply func([]byte) []byte) (fwdServer, chan fwdHit)
}

func fwdLoopbackServer(t *testing.T, a net.Addr, tr fwdTransport) fwdServer {
	ap := fwdLoopback(t, a)
	return fwdServer{addr: ap.Addr(), port: ap.Port(), transports: []fwdTransport{tr}}
}

func fwdListenUDP(t *testing.T) *net.UDPConn {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return pc
}

var fwdPlainRig = fwdRig{"plain", fwdPlain, func(t *testing.T, _ *tls.Config, reply func([]byte) []byte) (fwdServer, chan fwdHit) {
	pc := fwdListenUDP(t)
	hits := fwdServeUDP(t, pc, func(q []byte) [][]byte {
		if a := reply(q); a != nil {
			return [][]byte{a}
		}
		return nil
	})
	return fwdLoopbackServer(t, pc.LocalAddr(), fwdPlain), hits
}}

var fwdEncryptedRigs = []fwdRig{
	{"DoT", fwdDoT, func(t *testing.T, serverTLS *tls.Config, reply func([]byte) []byte) (fwdServer, chan fwdHit) {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
		if err != nil {
			t.Fatal(err)
		}
		return fwdLoopbackServer(t, ln.Addr(), fwdDoT), fwdServeStream(t, ln, fwdFramed(reply))
	}},
	{"DoH2", fwdDoH2, func(t *testing.T, serverTLS *tls.Config, reply func([]byte) []byte) (fwdServer, chan fwdHit) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		hits := fwdHits()
		fwdServeDoH2(t, ln, serverTLS, fwdDoHHandler(hits, reply))
		return fwdLoopbackServer(t, ln.Addr(), fwdDoH2), hits
	}},
	{"DoH3", fwdDoH3, func(t *testing.T, serverTLS *tls.Config, reply func([]byte) []byte) (fwdServer, chan fwdHit) {
		pc := fwdListenUDP(t)
		hits := fwdHits()
		fwdServeDoH3(t, pc, serverTLS, fwdDoHHandler(hits, reply))
		return fwdLoopbackServer(t, pc.LocalAddr(), fwdDoH3), hits
	}},
	{"DoQ", fwdDoQ, func(t *testing.T, serverTLS *tls.Config, reply func([]byte) []byte) (fwdServer, chan fwdHit) {
		pc := fwdListenUDP(t)
		return fwdLoopbackServer(t, pc.LocalAddr(), fwdDoQ), fwdServeDoQ(t, pc, serverTLS, fwdFramed(reply))
	}},
}

func fwdAllRigs() []fwdRig { return append([]fwdRig{fwdPlainRig}, fwdEncryptedRigs...) }
