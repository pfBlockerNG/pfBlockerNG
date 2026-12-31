package forward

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
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/dns/dnsmessage"
)

const watchdog = 10 * time.Second

// fakeClock is the cache's and the health's time, moved by the test.
type fakeClock struct{ ns atomic.Int64 }

func (c *fakeClock) NowNano() int64          { return c.ns.Load() }
func (c *fakeClock) advance(d time.Duration) { c.ns.Add(int64(d)) }

func newClock() *fakeClock {
	c := &fakeClock{}
	c.ns.Store(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	return c
}

// query is a query for name of type qt; do sets the DO bit in an OPT record, cd the CD bit.
func query(t *testing.T, name string, qt dnsmessage.Type, do, cd bool) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4298, RecursionDesired: true, CheckingDisabled: cd})
	b.EnableCompression()
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: qt, Class: dnsmessage.ClassINET})
	if do {
		_ = b.StartAdditionals()
		var opt dnsmessage.ResourceHeader
		_ = opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, true)
		_ = b.OPTResource(opt, dnsmessage.OPTResource{})
	}
	wire, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

// answerer builds the reply of a fake upstream to q.
type answerer func(q dnsmessage.Message) dnsmessage.Message

// aRecord answers every A question with addr, ttl seconds.
func aRecord(addr string, ttl uint32) answerer {
	return func(q dnsmessage.Message) dnsmessage.Message {
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true}, Questions: q.Questions}
		if len(q.Questions) == 1 && q.Questions[0].Type == dnsmessage.TypeA {
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA,
				Class: dnsmessage.ClassINET, TTL: ttl}, Body: &dnsmessage.AResource{A: netip.MustParseAddr(addr).As4()}}}
		}
		return m
	}
}

// rcodeOnly answers with rcode and, for soa, an SOA of TTL soaTTL and MINIMUM min in the authority section.
func rcodeOnly(rcode dnsmessage.RCode, soa bool, soaTTL, minimum uint32) answerer {
	return func(q dnsmessage.Message) dnsmessage.Message {
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RCode: rcode}, Questions: q.Questions}
		if soa {
			m.Authorities = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example."),
				Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: soaTTL}, Body: &dnsmessage.SOAResource{
				NS: dnsmessage.MustNewName("ns.example."), MBox: dnsmessage.MustNewName("h.example."), MinTTL: minimum}}}
		}
		return m
	}
}

func reply(a answerer, wire []byte) []byte {
	var q dnsmessage.Message
	if q.Unpack(wire) != nil {
		return nil
	}
	m := a(q)
	out, _ := m.Pack()
	return out
}

// plainServer is a fake upstream on 127.0.0.1 over UDP and TCP, one port: it counts the queries it answers.
type plainServer struct {
	addr  netip.AddrPort
	asked atomic.Int32
	a     atomic.Pointer[answerer]
}

func (s *plainServer) answer(a answerer) { s.a.Store(&a) }

func newPlainServer(t *testing.T, a answerer) *plainServer {
	t.Helper()
	s := &plainServer{}
	s.answer(a)
	var tl net.Listener
	var uc net.PacketConn
	for range 50 {
		var err error
		if uc, err = net.ListenPacket("udp4", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if tl, err = net.Listen("tcp4", uc.LocalAddr().String()); err == nil {
			break
		}
		_ = uc.Close()
	}
	t.Cleanup(func() { _ = uc.Close(); _ = tl.Close() })
	s.addr = netip.MustParseAddrPort(uc.LocalAddr().String())
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := uc.ReadFrom(buf)
			if err != nil {
				return
			}
			s.asked.Add(1)
			if out := reply(*s.a.Load(), buf[:n]); out != nil {
				_, _ = uc.WriteTo(out, from)
			}
		}
	}()
	go func() {
		for {
			conn, err := tl.Accept()
			if err != nil {
				return
			}
			go serveStream(conn, s)
		}
	}()
	return s
}

func serveStream(conn net.Conn, s *plainServer) {
	defer conn.Close()
	for {
		q, err := readFrame(conn)
		if err != nil {
			return
		}
		s.asked.Add(1)
		out := reply(*s.a.Load(), q)
		frame := binary.BigEndian.AppendUint16(nil, uint16(len(out)))
		if _, err := conn.Write(append(frame, out...)); err != nil {
			return
		}
	}
}

func newRouter(t *testing.T, cfg Config, clock *fakeClock, s Seams) *Router {
	t.Helper()
	s.Clock = clock
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}
	r := NewWith(cfg, nil, nil, t.Logf, s)
	t.Cleanup(r.Close)
	return r
}

func ask(t *testing.T, r *Router, wire []byte) dnsmessage.Message {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	out := r.Exchange(ctx, wire, func(context.Context, []byte) []byte { return nil })
	var m dnsmessage.Message
	if out == nil || m.Unpack(out) != nil {
		t.Fatalf("no reply (%x)", out)
	}
	return m
}

func ttlOf(m dnsmessage.Message) uint32 {
	for _, rr := range append(m.Answers, m.Authorities...) {
		return rr.Header.TTL
	}
	return 0
}

// Scenario (#4298): a reply is kept for min(its TTL, the maximum cache time) from when it was stored; a hit's TTL follows the
// time left, and a read never extends the entry.
func TestAReplyIsCachedForTheLeastOfItsTTLAndTheMaximumAndAReadNeverExtendsIt(t *testing.T) {
	for _, c := range []struct {
		name          string
		ttl, max      uint32
		lifetime      uint32
		hitAt, hitTTL uint32
	}{
		{"the maximum is shorter", 300, 60, 60, 25, 35},
		{"the record's TTL is shorter", 20, 60, 20, 5, 15},
	} {
		t.Run(c.name, func(t *testing.T) {
			clock := newClock()
			up := newPlainServer(t, aRecord("192.0.2.7", c.ttl))
			r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: up.addr}}, CacheSize: 100,
				CacheMax: time.Duration(c.max) * time.Second}, clock, Seams{})
			q := query(t, "cached.example.", dnsmessage.TypeA, false, false)

			if got := ttlOf(ask(t, r, q)); got != c.ttl {
				t.Fatalf("the first answer's TTL = %d, want the upstream's %d", got, c.ttl)
			}
			clock.advance(time.Duration(c.hitAt) * time.Second)
			if got := ttlOf(ask(t, r, q)); got != c.hitTTL || up.asked.Load() != 1 {
				t.Errorf("a hit after %ds: TTL %d, upstream asked %d times; want TTL %d from the cache (asked once)", c.hitAt, got,
					up.asked.Load(), c.hitTTL)
			}
			clock.advance(time.Duration(c.lifetime-c.hitAt-1) * time.Second)
			ask(t, r, q)
			if up.asked.Load() != 1 {
				t.Errorf("one second before its lifetime the reply was asked again: %d", up.asked.Load())
			}
			clock.advance(time.Second)
			ask(t, r, q)
			if up.asked.Load() != 2 {
				t.Errorf("at the end of its lifetime (%ds, reads included) the upstream was asked %d times, want 2", c.lifetime, up.asked.Load())
			}
		})
	}
}

// Scenario (RFC 2308): NXDOMAIN and NODATA are cached for min(SOA TTL, SOA MINIMUM); without an SOA, and SERVFAIL or REFUSED, never.
func TestNegativeRepliesFollowRFC2308AndFailuresAreNeverCached(t *testing.T) {
	for _, c := range []struct {
		name   string
		a      answerer
		cached time.Duration // 0: never
	}{
		{"NXDOMAIN", rcodeOnly(dnsmessage.RCodeNameError, true, 600, 30), 30 * time.Second},
		{"NODATA", rcodeOnly(dnsmessage.RCodeSuccess, true, 40, 900), 40 * time.Second},
		{"NXDOMAIN without an SOA", rcodeOnly(dnsmessage.RCodeNameError, false, 0, 0), 0},
		{"SERVFAIL", rcodeOnly(dnsmessage.RCodeServerFailure, true, 600, 600), 0},
		{"REFUSED", rcodeOnly(dnsmessage.RCodeRefused, true, 600, 600), 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			clock := newClock()
			up := newPlainServer(t, c.a)
			r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: up.addr}}, CacheSize: 100, CacheMax: time.Hour}, clock, Seams{})
			q := query(t, "neg.example.", dnsmessage.TypeA, false, false)
			ask(t, r, q)
			ask(t, r, q)
			wantAsked := int32(1)
			if c.cached == 0 {
				wantAsked = 2
			}
			if up.asked.Load() != wantAsked {
				t.Fatalf("asked twice in a row: the upstream answered %d, want %d", up.asked.Load(), wantAsked)
			}
			if c.cached > 0 {
				clock.advance(c.cached)
				ask(t, r, q)
				if up.asked.Load() != 2 {
					t.Errorf("after %s the negative reply was still served from the cache", c.cached)
				}
			}
		})
	}
}

// Scenario (#4298): the cache key holds the DO and CD bits and the route; Clear Cache empties it.
func TestTheCacheKeyHoldsDOAndCDAndClearCacheEmptiesIt(t *testing.T) {
	clock := newClock()
	up := newPlainServer(t, aRecord("192.0.2.8", 300))
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: up.addr}}, CacheSize: 100, CacheMax: time.Hour}, clock, Seams{})
	for i, q := range [][]byte{query(t, "k.example.", dnsmessage.TypeA, false, false), query(t, "k.example.", dnsmessage.TypeA, true, false),
		query(t, "k.example.", dnsmessage.TypeA, false, true), query(t, "K.Example.", dnsmessage.TypeA, false, false)} {
		ask(t, r, q)
		want := int32(min(i+1, 3))
		if up.asked.Load() != want {
			t.Fatalf("query %d: upstream asked %d times, want %d (DO and CD apart; the name's case is one key)", i, up.asked.Load(), want)
		}
	}
	r.ClearCache()
	ask(t, r, query(t, "k.example.", dnsmessage.TypeA, false, false))
	if up.asked.Load() != 4 {
		t.Errorf("after Clear Cache the upstream was asked %d times, want 4", up.asked.Load())
	}
}

// Scenario (#6304): a client is not served a reply to a query with other RD or AD flags.
//
// Given a server that copies the flags of a query, when clients ask the same question with and without RD and AD, twice, then each
// reply has the flags of its own query, and the server is asked once for each combination.
func TestTheCacheKeyHoldsRDAndAD(t *testing.T) {
	up := newPlainServer(t, func(q dnsmessage.Message) dnsmessage.Message {
		m := aRecord("192.0.2.8", 300)(q)
		m.RecursionDesired, m.AuthenticData = q.RecursionDesired, q.AuthenticData
		return m
	})
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: up.addr}}, CacheSize: 100, CacheMax: time.Hour}, newClock(), Seams{})
	for i := range 8 {
		rd, ad := i&1 != 0, i&2 != 0
		wire := query(t, "flags.example.", dnsmessage.TypeA, false, false)
		wire[2], wire[3] = byte(i&1), byte(i&2)<<4
		if m := ask(t, r, wire); m.RecursionDesired != rd || m.AuthenticData != ad {
			t.Errorf("query %d with RD %v and AD %v got a reply with RD %v and AD %v", i, rd, ad, m.RecursionDesired, m.AuthenticData)
		}
	}
	if up.asked.Load() != 4 {
		t.Errorf("the server was asked %d times, want 4", up.asked.Load())
	}
}

// Scenario: a server that does not answer is passed over for the next; after two failures it rests and the next is asked first.
func TestAServerThatDoesNotAnswerFailsOverToTheNext(t *testing.T) {
	clock := newClock()
	up := newPlainServer(t, aRecord("192.0.2.9", 60))
	// a port nothing listens on: refused at once
	gone := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(freeport.Get(t)))
	r := newRouter(t, Config{Servers: []Server{{Transport: TCP, Addr: gone}, {Transport: UDP, Addr: up.addr}}}, clock, Seams{})
	for range 3 {
		m := ask(t, r, query(t, "f.example.", dnsmessage.TypeA, false, false))
		if len(m.Answers) != 1 {
			t.Fatalf("no answer through the second server: %+v", m)
		}
	}
	if r.def.upstreams[0].healthy() {
		t.Error("a server that failed twice is still asked first")
	}
	clock.advance(downFor)
	if !r.def.upstreams[0].healthy() {
		t.Error("the resting server is not asked first again once its rest is over")
	}
}

// Scenario (#4298, #6532): in Unbound mode a query Unbound does not answer has no answer; once Unbound counts as down pfB-DNS notifies
// the user and forwards to the fallback, that query included, until a probe finds Unbound answering again.
func TestUnboundModeFallsBackWhileUnboundDoesNotAnswerAndReturns(t *testing.T) {
	clock := newClock()
	fallback := newPlainServer(t, aRecord("192.0.2.10", 60))
	var unboundUp atomic.Bool
	var unboundAsked atomic.Int32
	var notices []string
	var mu sync.Mutex
	answer := func(_ context.Context, w []byte) []byte {
		if !unboundUp.Load() {
			return nil
		}
		return reply(aRecord("192.0.2.53", 60), w)
	}
	// a query's ask is counted; the probe's, every millisecond, is not
	unbound := func(ctx context.Context, w []byte) []byte {
		unboundAsked.Add(1)
		return answer(ctx, w)
	}
	r := NewWith(Config{Unbound: true, Fallback: []Server{{Transport: UDP, Addr: fallback.addr}}, Timeout: 2 * time.Second}, answer,
		func(s string) { mu.Lock(); notices = append(notices, s); mu.Unlock() }, t.Logf, Seams{Clock: clock, ProbeEvery: time.Millisecond})
	t.Cleanup(r.Close)
	ask := func() []byte {
		ctx, cancel := context.WithTimeout(context.Background(), watchdog)
		defer cancel()
		return r.Exchange(ctx, query(t, "u.example.", dnsmessage.TypeA, false, false), unbound)
	}
	exchange := func() string {
		var m dnsmessage.Message
		if err := m.Unpack(ask()); err != nil || len(m.Answers) != 1 {
			t.Fatalf("no answer: %v %+v", err, m)
		}
		a := m.Answers[0].Body.(*dnsmessage.AResource).A
		return netip.AddrFrom4(a).String()
	}
	unboundUp.Store(true)
	if got := exchange(); got != "192.0.2.53" {
		t.Fatalf("with Unbound answering the reply came from %s, want Unbound's", got)
	}

	unboundUp.Store(false)
	for i := range unboundDownAfter - 1 {
		if got := ask(); got != nil || fallback.asked.Load() != 0 {
			t.Fatalf("query %d Unbound did not answer: reply %x, the fallback asked %d times; want no reply and the fallback not asked", i, got, fallback.asked.Load())
		}
	}
	mu.Lock()
	if len(notices) != 0 {
		t.Errorf("notices while Unbound counts as up: %q, want none", notices)
	}
	mu.Unlock()
	if got := exchange(); got != "192.0.2.10" {
		t.Fatalf("the query that finds Unbound down: reply from %s, want the fallback's", got)
	}
	mu.Lock()
	if len(notices) != 1 || notices[0] == "" {
		t.Errorf("notices after Unbound stopped answering: %q, want one fallback notice", notices)
	}
	mu.Unlock()
	asked := unboundAsked.Load()
	if got := exchange(); got != "192.0.2.10" || unboundAsked.Load() != asked {
		t.Errorf("fallen back: reply from %s; want the fallback without asking Unbound per query", got)
	}

	unboundUp.Store(true)
	// the probe clears the fallback, then closes its notice: wait for the notice, the last of the two
	deadline := time.Now().Add(watchdog)
	for {
		mu.Lock()
		closed := len(notices) >= 2
		mu.Unlock()
		if closed && !r.down.Load() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("STUCK: the probe never found Unbound answering again")
		}
		time.Sleep(time.Millisecond)
	}
	if got := exchange(); got != "192.0.2.53" {
		t.Errorf("Unbound answers again: reply from %s, want Unbound's", got)
	}
	mu.Lock()
	if len(notices) != 2 || notices[1] != "" {
		t.Errorf("notices %q: want the fallback notice closed (an empty one) when Unbound answers again", notices)
	}
	mu.Unlock()
}

// Scenario: a domain override routes its names (and those under it) to its own servers.
func TestADomainOverrideRoutesItsNamesToItsServers(t *testing.T) {
	clock := newClock()
	def := newPlainServer(t, aRecord("192.0.2.1", 60))
	corp := newPlainServer(t, aRecord("10.0.0.1", 60))
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: def.addr}},
		Domains: []DomainRoute{{Domain: "corp.example", Servers: []Server{{Transport: UDP, Addr: corp.addr}}}}}, clock, Seams{})
	for name, want := range map[string]*plainServer{"host.corp.example.": corp, "corp.example.": corp, "notcorp.example.": def} {
		before := want.asked.Load()
		ask(t, r, query(t, name, dnsmessage.TypeA, false, false))
		if want.asked.Load() != before+1 {
			t.Errorf("%s was not asked of its route's server", name)
		}
	}
}

// testCert is a certificate for dns.test and 127.0.0.1, and a pool that trusts it.
func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dns.test"}, DNSNames: []string{"dns.test"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// Scenario (#4298): each transport reaches its server, verified by its certificate, by address or by host name.
func TestEachTransportAnswersAndVerifiesItsServer(t *testing.T) {
	cert, pool := testCert(t)
	a := aRecord("192.0.2.77", 60)
	asked := &plainServer{}
	asked.answer(a)

	tcpL, _ := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	t.Cleanup(func() { _ = tcpL.Close() })
	go func() {
		for {
			c, err := tcpL.Accept()
			if err != nil {
				return
			}
			go serveStream(c, asked)
		}
	}()

	dohHandler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		asked.asked.Add(1)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply(a, body))
	})
	h2L, _ := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
	h2s := &http.Server{Handler: dohHandler}
	h2s.Protocols = new(http.Protocols)
	h2s.Protocols.SetHTTP2(true)
	go func() { _ = h2s.Serve(h2L) }()
	t.Cleanup(func() { _ = h2s.Close() })

	h3c, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	h3s := &http3.Server{Handler: dohHandler, TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}})}
	go func() { _ = h3s.Serve(h3c) }()
	t.Cleanup(func() { _ = h3s.Close() })

	doqL, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"doq"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = doqL.Close() })
	go func() {
		for {
			conn, err := doqL.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				for {
					s, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					q, err := readFrame(s)
					if err != nil {
						return
					}
					asked.asked.Add(1)
					out := reply(a, q)
					_, _ = s.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
					_ = s.Close()
				}
			}()
		}
	}()

	plain := newPlainServer(t, a)
	at := func(addr string) netip.AddrPort { return netip.MustParseAddrPort(addr) }
	for _, c := range []struct {
		name string
		s    Server
	}{
		{"UDP", Server{Transport: UDP, Addr: plain.addr}},
		{"TCP", Server{Transport: TCP, Addr: plain.addr}},
		{"DoT by address", Server{Transport: DoT, Addr: at(tcpL.Addr().String())}},
		{"DoT by host name", Server{Transport: DoT, Addr: at(tcpL.Addr().String()), Host: "dns.test"}},
		{"DoH over HTTP/3", Server{Transport: DoH3, Addr: at(h3c.LocalAddr().String()), Host: "dns.test"}},
		{"DoH over HTTP/2", Server{Transport: DoH2, Addr: at(h2L.Addr().String()), Host: "dns.test"}},
		{"DoQ", Server{Transport: DoQ, Addr: at(doqL.Addr().String()), Host: "dns.test"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRouter(t, Config{Servers: []Server{c.s}}, newClock(), Seams{TLS: &tls.Config{RootCAs: pool}})
			m := ask(t, r, query(t, "t.example.", dnsmessage.TypeA, false, false))
			if len(m.Answers) != 1 || m.ID != 0x4298 {
				t.Errorf("%s: reply %+v, want the server's answer under the query's id", c.name, m)
			}
		})
	}

	t.Run("a certificate that does not name the server is refused", func(t *testing.T) {
		r := newRouter(t, Config{Servers: []Server{{Transport: DoT, Addr: at(tcpL.Addr().String()), Host: "other.test"}}}, newClock(),
			Seams{TLS: &tls.Config{RootCAs: pool}})
		ctx, cancel := context.WithTimeout(context.Background(), watchdog)
		defer cancel()
		if out := r.Exchange(ctx, query(t, "t.example.", dnsmessage.TypeA, false, false), nil); out != nil {
			t.Errorf("a DoT server whose certificate names another host answered: %x", out)
		}
	})
}

// Scenario (#4298): a server named only by its host is resolved through the bootstrap servers.
func TestAServerNamedOnlyByHostIsResolvedThroughTheBootstrap(t *testing.T) {
	cert, pool := testCert(t)
	served := &plainServer{}
	served.answer(aRecord("192.0.2.88", 60))
	l, _ := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serveStream(c, served)
		}
	}()
	boot := newPlainServer(t, aRecord("127.0.0.1", 300))
	port := netip.MustParseAddrPort(l.Addr().String()).Port()
	r := newRouter(t, Config{Servers: []Server{{Transport: DoT, Addr: netip.AddrPortFrom(netip.Addr{}, port), Host: "dns.test"}},
		Bootstrap: []netip.AddrPort{boot.addr}}, newClock(), Seams{TLS: &tls.Config{RootCAs: pool}})
	m := ask(t, r, query(t, "b.example.", dnsmessage.TypeA, false, false))
	if len(m.Answers) != 1 || boot.asked.Load() == 0 || served.asked.Load() != 1 {
		t.Errorf("reply %+v, bootstrap asked %d, server asked %d: want the server, found through the bootstrap", m, boot.asked.Load(),
			served.asked.Load())
	}
}

// questionOf is the question name m's reply carries.
func questionOf(m dnsmessage.Message) string {
	if len(m.Questions) != 1 {
		return ""
	}
	return m.Questions[0].Name.String()
}

// Scenario (#4303): names differ unless they are equal under ASCII case folding (RFC 4343): a name with a Unicode letter that
// folds to an ASCII one, or bytes that are not UTF-8, is its own cache entry and its own route.
func TestNamesAreFoldedInASCIIOnly(t *testing.T) {
	for _, c := range []struct{ name, other string }{
		{"K.example.", "k.example."},       // KELVIN SIGN folds to k in Unicode
		{"\xff.example.", "\xfe.example."}, // both decode to U+FFFD
	} {
		clock := newClock()
		up := newPlainServer(t, aRecord("192.0.2.11", 300))
		r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: up.addr}}, CacheSize: 100, CacheMax: time.Hour}, clock, Seams{})
		ask(t, r, query(t, c.name, dnsmessage.TypeA, false, false))
		m := ask(t, r, query(t, c.other, dnsmessage.TypeA, false, false))
		if up.asked.Load() != 2 || questionOf(m) != c.other {
			t.Errorf("%q after %q: upstream asked %d times, reply for %q; want %q asked of the upstream", c.other, c.name,
				up.asked.Load(), questionOf(m), c.other)
		}
	}

	def := newPlainServer(t, aRecord("192.0.2.1", 60))
	k := newPlainServer(t, aRecord("10.0.0.1", 60))
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: def.addr}},
		Domains: []DomainRoute{{Domain: "k.example", Servers: []Server{{Transport: UDP, Addr: k.addr}}}}}, newClock(), Seams{})
	ask(t, r, query(t, "K.example.", dnsmessage.TypeA, false, false))
	if k.asked.Load() != 0 || def.asked.Load() != 1 {
		t.Errorf("\\u212a.example. went to the k.example route (asked %d) and the default %d times; want the default route", k.asked.Load(),
			def.asked.Load())
	}
}

// Scenario (#4303): a reply answers only the query's own question: its name equal under ASCII folding, its type and class exact.
func TestAReplyAnswersOnlyTheQuerysQuestion(t *testing.T) {
	a := aRecord("192.0.2.1", 60)
	https := dnsmessage.Type(65) // 0x41, 'A'
	// qdcount is the same reply, its question there but its QDCOUNT n
	qdcount := func(n uint16) []byte {
		r := reply(a, query(t, "\xff.example.", https, false, false))
		binary.BigEndian.PutUint16(r[4:6], n)
		return r
	}
	for _, c := range []struct {
		name         string
		query, reply []byte
		want         bool
	}{
		{"the same question", query(t, "\xff.example.", https, false, false), reply(a, query(t, "\xff.example.", https, false, false)), true},
		{"the name in another ASCII case", query(t, "\xff.example.", https, false, false), reply(a, query(t, "\xff.EXAMPLE.", https, false, false)), true},
		{"other bytes that are not UTF-8 either", query(t, "\xff.example.", https, false, false), reply(a, query(t, "\xfe.example.", https, false, false)), false},
		{"a type that differs by 0x20 (97, 'a')", query(t, "\xff.example.", https, false, false), reply(a, query(t, "\xff.example.", 97, false, false)), false},
		{"QDCOUNT 0", query(t, "\xff.example.", https, false, false), qdcount(0), false},
		{"QDCOUNT 2", query(t, "\xff.example.", https, false, false), qdcount(2), false},
	} {
		if got := matches(c.query, c.reply); got != c.want {
			t.Errorf("%s: matches = %v, want %v", c.name, got, c.want)
		}
	}
}

// Scenario (#4303): plain UDP asks the upstream under an id of its own, drawn per exchange, so that an off-path forger cannot
// take it from the client's query; the client gets its reply under its own id.
func TestPlainUDPAsksUnderARandomIDAndRepliesUnderTheClients(t *testing.T) {
	var mu sync.Mutex
	var ids []uint16
	a := aRecord("192.0.2.12", 60)
	up := newPlainServer(t, func(q dnsmessage.Message) dnsmessage.Message {
		mu.Lock()
		ids = append(ids, q.ID)
		mu.Unlock()
		return a(q)
	})
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: up.addr}}}, newClock(), Seams{})
	for range 4 {
		if m := ask(t, r, query(t, "id.example.", dnsmessage.TypeA, false, false)); m.ID != 0x4298 {
			t.Fatalf("reply id %#x, want the client's 0x4298", m.ID)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	clients := 0
	for _, id := range ids {
		if id == 0x4298 {
			clients++
		}
	}
	if clients == len(ids) {
		t.Errorf("the upstream was asked under the client's id every time (%#x)", ids)
	}
}

// Scenario (#4303): names Unbound is slow to resolve are not Unbound down: while Unbound answers its probe, a run of queries
// it did not answer in time never falls back to the public servers, nor notifies. None of them is sent there either (#6532).
func TestSlowNamesDoNotFallBackWhileUnboundAnswersItsProbe(t *testing.T) {
	fallback := newPlainServer(t, aRecord("192.0.2.10", 60))
	var notices atomic.Int32
	var unboundAsked atomic.Int32
	probe := func(_ context.Context, w []byte) []byte { return reply(aRecord("192.0.2.53", 60), w) }
	r := NewWith(Config{Unbound: true, Fallback: []Server{{Transport: UDP, Addr: fallback.addr}}, Timeout: 2 * time.Second}, probe,
		func(string) { notices.Add(1) }, t.Logf, Seams{Clock: newClock(), ProbeEvery: time.Hour})
	t.Cleanup(r.Close)
	slow := func(context.Context, []byte) []byte { unboundAsked.Add(1); return nil }
	for i := range 2 * unboundDownAfter {
		ctx, cancel := context.WithTimeout(context.Background(), watchdog)
		got := r.Exchange(ctx, query(t, "slow.example.", dnsmessage.TypeA, false, false), slow)
		cancel()
		if got != nil || fallback.asked.Load() != 0 {
			t.Fatalf("slow name %d: reply %x, the fallback asked %d times; want no reply and the fallback not asked", i+1, got, fallback.asked.Load())
		}
		if !r.Unbound() || notices.Load() != 0 || unboundAsked.Load() != int32(i+1) {
			t.Fatalf("after %d slow names: Unbound route %v, %d notices, Unbound asked %d times; want Unbound kept and asked each time",
				i+1, r.Unbound(), notices.Load(), unboundAsked.Load())
		}
	}
}

// Scenario (#6528): with no fallback server, a query Unbound does not answer has no answer, however many went before it and whether or
// not Unbound answers its probe: Unbound is asked each time, nobody is notified, and once Unbound answers its reply is served at once.
func TestWithoutAFallbackUnboundIsAskedEveryTimeAndNobodyIsNotified(t *testing.T) {
	var up atomic.Bool
	var notices, asked atomic.Int32
	none := func(context.Context, []byte) []byte { return nil }
	r := NewWith(Config{Unbound: true, Timeout: 2 * time.Second}, none, func(string) { notices.Add(1) }, t.Logf,
		Seams{Clock: newClock(), ProbeEvery: time.Hour})
	t.Cleanup(r.Close)
	unbound := func(_ context.Context, w []byte) []byte {
		asked.Add(1)
		if !up.Load() {
			return nil
		}
		return reply(aRecord("192.0.2.53", 60), w)
	}
	exchange := func() []byte {
		ctx, cancel := context.WithTimeout(context.Background(), watchdog)
		defer cancel()
		return r.Exchange(ctx, query(t, "u.example.", dnsmessage.TypeA, false, false), unbound)
	}
	for i := range 2 * unboundDownAfter {
		if got := exchange(); got != nil || !r.Unbound() || notices.Load() != 0 || asked.Load() != int32(i+1) {
			t.Fatalf("after %d queries without an answer: reply %x, Unbound route %v, %d notices, Unbound asked %d times; want no reply, Unbound kept and asked each time",
				i+1, got, r.Unbound(), notices.Load(), asked.Load())
		}
	}
	up.Store(true)
	if exchange() == nil {
		t.Error("Unbound answers again: no reply, want Unbound's")
	}
}

// Scenario (#4303): a router replaced or closed while its fallback is in effect closes its fallback notice: nothing else would.
func TestClosingARouterThatFellBackClosesItsNotice(t *testing.T) {
	fallback := newPlainServer(t, aRecord("192.0.2.10", 60))
	var mu sync.Mutex
	var notices []string
	none := func(context.Context, []byte) []byte { return nil }
	r := NewWith(Config{Unbound: true, Fallback: []Server{{Transport: UDP, Addr: fallback.addr}}, Timeout: 2 * time.Second}, none,
		func(s string) { mu.Lock(); notices = append(notices, s); mu.Unlock() }, t.Logf, Seams{Clock: newClock(), ProbeEvery: time.Hour})
	for range unboundDownAfter {
		ctx, cancel := context.WithTimeout(context.Background(), watchdog)
		r.Exchange(ctx, query(t, "down.example.", dnsmessage.TypeA, false, false), none)
		cancel()
	}
	if r.Unbound() {
		t.Fatal("Unbound did not answer and its probe did not either: want the fallback in effect")
	}
	r.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(notices) != 2 || notices[0] == "" || notices[1] != "" {
		t.Errorf("notices %q: want the fallback notice, then closed when the router closes", notices)
	}
}

// Scenario (#4303): a query still probing Unbound when its router closes opens no fallback notice: nothing would close it.
func TestAQueryProbingWhileItsRouterClosesLeavesNoNoticeOpen(t *testing.T) {
	fallback := newPlainServer(t, aRecord("192.0.2.10", 60))
	var mu sync.Mutex
	var notices []string
	probing, release := make(chan struct{}), make(chan struct{})
	held := func(context.Context, []byte) []byte { close(probing); <-release; return nil }
	none := func(context.Context, []byte) []byte { return nil }
	r := NewWith(Config{Unbound: true, Fallback: []Server{{Transport: UDP, Addr: fallback.addr}}, Timeout: 2 * time.Second}, held,
		func(s string) { mu.Lock(); notices = append(notices, s); mu.Unlock() }, t.Logf, Seams{Clock: newClock(), ProbeEvery: time.Hour})
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	for range unboundDownAfter - 1 {
		r.Exchange(ctx, query(t, "down.example.", dnsmessage.TypeA, false, false), none)
	}
	q, done := query(t, "down.example.", dnsmessage.TypeA, false, false), make(chan struct{})
	go func() { defer close(done); r.Exchange(ctx, q, none) }()
	<-probing
	r.Close()
	close(release)
	<-done
	mu.Lock()
	defer mu.Unlock()
	if len(notices) > 0 && notices[len(notices)-1] != "" {
		t.Errorf("notices %q: a notice is left open after the router closed", notices)
	}
}

// Scenario (#4303): a query that took the router before it was replaced opens no upstream connection once it is closed: nothing
// would close that connection again.
func TestAClosedRouterOpensNoUpstreamClient(t *testing.T) {
	up := newPlainServer(t, aRecord("192.0.2.13", 60))
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: up.addr}}}, newClock(), Seams{})
	r.Close()
	ctx, cancel := context.WithTimeout(context.Background(), watchdog)
	defer cancel()
	out := r.Exchange(ctx, query(t, "late.example.", dnsmessage.TypeA, false, false), nil)
	r.def.upstreams[0].mu.Lock()
	clients := len(r.def.upstreams[0].clients)
	r.def.upstreams[0].mu.Unlock()
	if out != nil || clients != 0 {
		t.Errorf("after Close: reply %x, %d upstream clients left open; want neither", out, clients)
	}
}

// manyA answers every question with n A records, ttl seconds each.
func manyA(n int, ttl uint32) answerer {
	return func(q dnsmessage.Message) dnsmessage.Message {
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true}, Questions: q.Questions}
		for i := range n {
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name,
				Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl}, Body: &dnsmessage.AResource{A: [4]byte{10, 0, byte(i >> 8), byte(i)}}})
		}
		return m
	}
}

// Scenario (#4303): the cache size counts replies, so a reply over maxCached bytes is not cached: a full cache stays a few
// megabytes, not hundreds.
func TestALargeReplyIsNotCached(t *testing.T) {
	up := newPlainServer(t, manyA(400, 300))
	r := newRouter(t, Config{Servers: []Server{{Transport: TCP, Addr: up.addr}}, CacheSize: 100, CacheMax: time.Hour}, newClock(), Seams{})
	q := query(t, "large.example.", dnsmessage.TypeA, false, false)
	ask(t, r, q)
	ask(t, r, q)
	if up.asked.Load() != 2 {
		t.Errorf("a reply of 400 records was served from the cache (upstream asked %d times, want 2)", up.asked.Load())
	}
}

// Scenario (#4303, RFC 6891 7): a client that sent no EDNS gets no OPT record, even when the cache holds a reply asked with EDNS.
func TestAClientWithoutEDNSGetsNoOPTFromTheCache(t *testing.T) {
	a := aRecord("192.0.2.15", 300)
	up := newPlainServer(t, func(q dnsmessage.Message) dnsmessage.Message {
		m := a(q)
		for _, rr := range q.Additionals {
			if rr.Header.Type == dnsmessage.TypeOPT {
				var opt dnsmessage.ResourceHeader
				_ = opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
				m.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
			}
		}
		return m
	})
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: up.addr}}, CacheSize: 100, CacheMax: time.Hour}, newClock(), Seams{})
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x4298, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("edns.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	_ = b.StartAdditionals()
	var opt dnsmessage.ResourceHeader
	_ = opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
	_ = b.OPTResource(opt, dnsmessage.OPTResource{})
	withEDNS, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if m := ask(t, r, withEDNS); len(m.Additionals) != 1 {
		t.Fatalf("the EDNS client got %d additional records, want the upstream's OPT", len(m.Additionals))
	}
	if m := ask(t, r, query(t, "edns.example.", dnsmessage.TypeA, false, false)); len(m.Additionals) != 0 || len(m.Answers) != 1 {
		t.Errorf("the client without EDNS got %d additional records and %d answers; want the answer without an OPT", len(m.Additionals),
			len(m.Answers))
	}
}

// Scenario (#4298): Unbound is not given up on at its first misses: it is asked again for the next queries, and only the
// unboundDownAfter-th miss in a row (with its probe unanswered) falls back.
func TestUnboundIsAskedAgainAfterItsFirstMisses(t *testing.T) {
	fallback := newPlainServer(t, aRecord("192.0.2.10", 60))
	var notices, asked atomic.Int32
	none := func(context.Context, []byte) []byte { return nil }
	r := NewWith(Config{Unbound: true, Fallback: []Server{{Transport: UDP, Addr: fallback.addr}}, Timeout: 2 * time.Second}, none,
		func(string) { notices.Add(1) }, t.Logf, Seams{Clock: newClock(), ProbeEvery: time.Hour})
	t.Cleanup(r.Close)
	unbound := func(context.Context, []byte) []byte { asked.Add(1); return nil }
	for i := 1; i <= 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), watchdog)
		r.Exchange(ctx, query(t, "miss.example.", dnsmessage.TypeA, false, false), unbound)
		cancel()
		if asked.Load() != int32(i) || (i < 3 && notices.Load() != 0) {
			t.Fatalf("query %d: Unbound asked %d times, %d notices; want it asked each time and no notice before the third miss", i,
				asked.Load(), notices.Load())
		}
	}
	if notices.Load() != 1 {
		t.Errorf("after three misses and an unanswered probe: %d notices, want the fallback notice", notices.Load())
	}
}

// Scenario (#4298): a truncated plain UDP reply is asked again over TCP, and the client gets the whole answer.
func TestATruncatedUDPReplyIsAskedAgainOverTCP(t *testing.T) {
	var n atomic.Int32
	a := aRecord("192.0.2.16", 60)
	up := newPlainServer(t, func(q dnsmessage.Message) dnsmessage.Message {
		if n.Add(1) == 1 { // the UDP ask comes first
			return dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, Truncated: true}, Questions: q.Questions}
		}
		return a(q)
	})
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: up.addr}}}, newClock(), Seams{})
	if m := ask(t, r, query(t, "tc.example.", dnsmessage.TypeA, false, false)); m.Truncated || len(m.Answers) != 1 || up.asked.Load() != 2 {
		t.Errorf("TC %v, %d answers, upstream asked %d times; want the whole answer, asked again over TCP", m.Truncated, len(m.Answers),
			up.asked.Load())
	}
}

// Scenario (#4298): a reply under another id is not the query's (spoofed or late).
func TestAReplyUnderAnotherIDDoesNotAnswerTheQuery(t *testing.T) {
	q := query(t, "id.example.", dnsmessage.TypeA, false, false)
	other := reply(aRecord("192.0.2.1", 60), q)
	other[1] ^= 1
	if matches(q, other) {
		t.Error("a reply under another id matches the query")
	}
}
