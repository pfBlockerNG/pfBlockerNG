package dns

import (
	"crypto/tls"
	"net/netip"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// Routes, failover, transport cooldown, plaintext refusal and bootstrap resolution of the forwarder (#4298).

func fwdSilent([]byte) []byte { return nil }

// Scenario: an upstream stops answering.
// Given a route to a silent upstream A and an answering upstream B,
// when a query's attempt on A times out, then B answers it and A cools down;
// while A cools down, queries go to B without waiting on A;
// once the cooldown ends, the next query probes A first again.
func TestFwdRouteFailsOverWhenAnUpstreamTimesOutAndProbesItAgainAfterItsCooldown(t *testing.T) {
	clk := newFwdFakeClock()
	a, aHits := fwdPlainRig.serve(t, nil, fwdSilent)
	b, bHits := fwdPlainRig.serve(t, nil, fwdAnswer("192.0.2.2"))
	r := fwdTestRoute(t, fwdTestConfig(clk, nil, nil), a, b)
	q := buildQuery(t, 0x1111, "www.example.", true)

	done := fwdAsync(fwdCtx(t), r, q)
	recvHit(t, aHits)
	clk.advance(fwdTestTimeout)
	res := fwdWait(t, done)
	if res.err != nil || answerIP(t, q, res.reply) != "192.0.2.2" {
		t.Fatalf("first query = %x, %v; want B's answer 192.0.2.2 once A timed out", res.reply, res.err)
	}
	recvHit(t, bHits)

	if got := answerIP(t, q, mustAnswer(t, fwdCtx(t), r, q)); got != "192.0.2.2" {
		t.Fatalf("query during A's cooldown = %s, want B's answer", got)
	}
	recvHit(t, bHits)
	if n := len(aHits); n != 0 {
		t.Fatalf("A got %d queries during its cooldown, want 0", n)
	}

	clk.advance(fwdTestCooldown)
	done = fwdAsync(fwdCtx(t), r, q)
	recvHit(t, aHits)
	clk.advance(fwdTestTimeout)
	if res := fwdWait(t, done); res.err != nil || answerIP(t, q, res.reply) != "192.0.2.2" {
		t.Fatalf("query after the cooldown = %x, %v; want A probed, then B's answer", res.reply, res.err)
	}
}

// Scenario: an upstream's preferred transport fails.
// Given an upstream offering DoQ, then DoT, whose DoQ port is silent,
// when the DoQ attempt times out, then DoT answers;
// while DoQ cools down, the next query is answered over DoT without trying DoQ (no clock move is needed);
// after the cooldown, DoQ is tried again first.
func TestFwdUpstreamUsesItsNextTransportWhileThePreferredOneCoolsDown(t *testing.T) {
	serverTLS, roots := fwdPKI(t)
	clk := newFwdFakeClock()
	pc, ln := fwdUDPAndTCP(t)
	quicHits := fwdServeUDP(t, pc, func([]byte) [][]byte { return nil })
	dotHits := fwdServeStream(t, tls.NewListener(ln, serverTLS), fwdFramed(fwdAnswer("192.0.2.3")))
	server := fwdLoopbackServer(t, ln.Addr(), fwdDoQ)
	server.transports = []fwdTransport{fwdDoQ, fwdDoT}
	r := fwdTestRoute(t, fwdTestConfig(clk, roots, nil), server)
	q := buildQuery(t, 0x2222, "www.example.", true)

	done := fwdAsync(fwdCtx(t), r, q)
	first := recvHit(t, quicHits)
	clk.advance(fwdTestTimeout)
	if res := fwdWait(t, done); res.err != nil || answerIP(t, q, res.reply) != "192.0.2.3" {
		t.Fatalf("first query = %x, %v; want the DoT answer once DoQ timed out", res.reply, res.err)
	}
	recvHit(t, dotHits)

	if got := answerIP(t, q, mustAnswer(t, fwdCtx(t), r, q)); got != "192.0.2.3" {
		t.Fatalf("query during DoQ's cooldown = %s, want the DoT answer", got)
	}

	clk.advance(fwdTestCooldown)
	done = fwdAsync(fwdCtx(t), r, q)
	for {
		if h := recvHit(t, quicHits); h.from != first.from {
			break // a new QUIC connection: DoQ is probed again
		}
	}
	clk.advance(fwdTestTimeout)
	if res := fwdWait(t, done); res.err != nil || answerIP(t, q, res.reply) != "192.0.2.3" {
		t.Fatalf("query after the cooldown = %x, %v; want DoQ probed, then the DoT answer", res.reply, res.err)
	}
}

// An upstream configured for DoT only never falls back to plaintext, even with a plain DNS server on the same port;
// listing plaintext after DoT allows it.
func TestFwdNeverFallsBackToPlaintextThatIsNotListed(t *testing.T) {
	_, roots := fwdPKI(t)
	pc, ln := fwdUDPAndTCP(t)
	plainHits := fwdServeUDP(t, pc, func(q []byte) [][]byte { return [][]byte{fwdAnswer("192.0.2.53")(q)} })
	go func() { // speaks no TLS: every connection is closed at once
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	server := fwdLoopbackServer(t, ln.Addr(), fwdDoT)
	q := buildQuery(t, 0x3333, "www.example.", true)

	ctx := fwdCtx(t)
	reply, err := fwdTestRoute(t, fwdTestConfig(newFwdFakeClock(), roots, nil), server).exchange(ctx, q)
	if ctx.Err() != nil {
		t.Fatal("STUCK/ENVIRONMENT: the exchange outlived the watchdog")
	}
	if err == nil {
		t.Fatalf("DoT-only exchange = %x, want an error when DoT fails", reply)
	}
	if n := len(plainHits); n != 0 {
		t.Fatalf("the plain server got %d queries from a DoT-only upstream, want 0", n)
	}

	server.transports = []fwdTransport{fwdDoT, fwdPlain}
	if got := answerIP(t, q, mustAnswer(t, fwdCtx(t), fwdTestRoute(t, fwdTestConfig(newFwdFakeClock(), roots, nil), server), q)); got != "192.0.2.53" {
		t.Fatalf("answer = %s, want the listed plaintext fallback's 192.0.2.53", got)
	}
}

// When every upstream of a route cools down, the route still tries them rather than failing without asking.
func TestFwdRouteStillTriesUpstreamsWhenAllAreCoolingDown(t *testing.T) {
	clk := newFwdFakeClock()
	answered := false
	server, hits := fwdPlainRig.serve(t, nil, func(q []byte) []byte {
		if !answered { // the first query goes unanswered, the next ones are answered
			answered = true
			return nil
		}
		return fwdAnswer("192.0.2.4")(q)
	})
	r := fwdTestRoute(t, fwdTestConfig(clk, nil, nil), server)
	q := buildQuery(t, 0x4444, "www.example.", true)

	done := fwdAsync(fwdCtx(t), r, q)
	recvHit(t, hits)
	clk.advance(fwdTestTimeout)
	if res := fwdWait(t, done); res.err == nil {
		t.Fatalf("first query = %x, want an error once its only upstream timed out", res.reply)
	}

	if got := answerIP(t, q, mustAnswer(t, fwdCtx(t), r, q)); got != "192.0.2.4" {
		t.Fatalf("query while the only upstream cools down = %s, want it asked anyway (192.0.2.4)", got)
	}
}

// A query goes to the route of the longest domain override its name is in or under (case-insensitively), and to the
// default route otherwise.
func TestFwdRoutesSendEachNameToItsLongestMatchingOverride(t *testing.T) {
	cfg := fwdTestConfig(newFwdFakeClock(), nil, nil)
	server := fwdServer{addr: netip.MustParseAddr("127.0.0.1"), port: 53, transports: []fwdTransport{fwdPlain}}
	def, corp, lab := fwdTestRoute(t, cfg, server), fwdTestRoute(t, cfg, server), fwdTestRoute(t, cfg, server)
	routes, err := newFwdRoutes(def, map[string]*fwdRoute{"corp.example": corp, "lab.corp.example.": lab})
	if err != nil {
		t.Fatalf("newFwdRoutes = %v", err)
	}
	for _, row := range []struct {
		name string
		want *fwdRoute
	}{
		{"corp.example.", corp},
		{"host.corp.example.", corp},
		{"HOST.Corp.EXAMPLE.", corp},
		{"lab.corp.example.", lab},
		{"a.b.lab.corp.example.", lab},
		{"xcorp.example.", def},
		{"example.", def},
		{"www.example.org.", def},
	} {
		if got := routes.route(buildQuery(t, 1, row.name, true)); got != row.want {
			t.Errorf("route(%s) = %p, want %p (default %p, corp %p, lab %p)", row.name, got, row.want, def, corp, lab)
		}
	}
	if got := routes.route([]byte{0, 1, 2}); got != def {
		t.Errorf("route(no header) = %p, want the default %p", got, def)
	}
}

// An override needs a valid domain name below the root.
func TestFwdRoutesRefuseOverridesThatAreNotADomain(t *testing.T) {
	cfg := fwdTestConfig(newFwdFakeClock(), nil, nil)
	def := fwdTestRoute(t, cfg, fwdServer{addr: netip.MustParseAddr("127.0.0.1"), transports: []fwdTransport{fwdPlain}})
	for _, name := range []string{"", ".", "a..example", strings.Repeat("a", 64) + ".example", strings.Repeat("abcdefghi.", 26)} {
		if _, err := newFwdRoutes(def, map[string]*fwdRoute{name: def}); err == nil {
			t.Errorf("newFwdRoutes(override %q) succeeded, want an error", name)
		}
	}
}

// An upstream that could never be reached is refused when the route is built.
func TestFwdRouteRefusesUpstreamsThatCannotWork(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	boot := newFwdBootstrap([]netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:53")}, fwdClock{})
	rows := []struct {
		name    string
		boot    *fwdBootstrap
		servers []fwdServer
	}{
		{"no upstream", boot, nil},
		{"no transport", boot, []fwdServer{{addr: ip}}},
		{"an unknown transport", boot, []fwdServer{{addr: ip, transports: []fwdTransport{fwdTransport(99)}}}},
		{"neither address nor name", boot, []fwdServer{{transports: []fwdTransport{fwdDoT}}}},
		{"a name without bootstrap servers", nil, []fwdServer{{host: "dns.example", transports: []fwdTransport{fwdDoT}}}},
		{"plaintext to a name", boot, []fwdServer{{host: "dns.example", transports: []fwdTransport{fwdPlain}}}},
	}
	for _, row := range rows {
		cfg := fwdTestConfig(newFwdFakeClock(), nil, row.boot)
		if r, err := newFwdRoute(cfg, row.servers); err == nil {
			r.close()
			t.Errorf("newFwdRoute(%s) succeeded, want an error", row.name)
		}
	}
}

// The route forwards no message too short to carry a DNS header.
func TestFwdRouteForwardsNoMessageWithoutAHeader(t *testing.T) {
	server, hits := fwdPlainRig.serve(t, nil, fwdAnswer("192.0.2.1"))
	r := fwdTestRoute(t, fwdTestConfig(newFwdFakeClock(), nil, nil), server)

	if reply, err := r.exchange(fwdCtx(t), []byte{0, 1, 2, 3}); err == nil {
		t.Fatalf("exchange(4 bytes) = %x, want an error", reply)
	}
	if n := len(hits); n != 0 {
		t.Fatalf("the upstream got %d messages, want 0", n)
	}
}

// fwdBootstrapServer answers A queries for upstream.test with 127.0.0.1 and everything else with NODATA, counting the
// A queries.
func fwdBootstrapServer(t *testing.T) (netip.AddrPort, chan fwdHit) {
	pc := fwdListenUDP(t)
	aQueries := fwdHits()
	fwdServeUDP(t, pc, func(q []byte) [][]byte {
		var m dnsmessage.Message
		if err := m.Unpack(q); err != nil || len(m.Questions) != 1 {
			return nil
		}
		if m.Questions[0].Type != dnsmessage.TypeA || !strings.EqualFold(m.Questions[0].Name.String(), "upstream.test.") {
			m.Response = true
			out, _ := m.Pack()
			return [][]byte{out}
		}
		aQueries <- fwdHit{wire: q}
		return [][]byte{fwdAnswer("127.0.0.1")(q)}
	})
	return fwdLoopback(t, pc.LocalAddr()), aQueries
}

// A DoT upstream given by name is reached at the address the bootstrap servers give for it, and verified by that name.
func TestFwdBootstrapResolvesAnUpstreamGivenByName(t *testing.T) {
	serverTLS, roots := fwdPKI(t)
	bootAddr, aQueries := fwdBootstrapServer(t)
	clk := newFwdFakeClock()
	server, _ := fwdEncryptedRigs[0].serve(t, serverTLS, fwdAnswer("192.0.2.5"))
	server.addr, server.host = netip.Addr{}, "upstream.test"
	r := fwdTestRoute(t, fwdTestConfig(clk, roots, newFwdBootstrap([]netip.AddrPort{bootAddr}, clk.clock())), server)
	q := buildQuery(t, 0x5555, "www.example.", true)

	if got := answerIP(t, q, mustAnswer(t, fwdCtx(t), r, q)); got != "192.0.2.5" {
		t.Fatalf("answer = %s, want the DoT upstream's 192.0.2.5", got)
	}
	recvHit(t, aQueries)
}

// A name the bootstrap servers resolved is asked again only once its answer is older than fwdBootstrapTTL.
func TestFwdBootstrapKeepsAnAddressUntilItExpires(t *testing.T) {
	bootAddr, aQueries := fwdBootstrapServer(t)
	clk := newFwdFakeClock()
	boot := newFwdBootstrap([]netip.AddrPort{bootAddr}, clk.clock())
	ctx := fwdCtx(t)
	lookup := func(when string) {
		t.Helper()
		addr, err := boot.lookup(ctx, "upstream.test")
		if err != nil || addr != netip.MustParseAddr("127.0.0.1") {
			t.Fatalf("lookup %s = %v, %v; want 127.0.0.1", when, addr, err)
		}
	}

	lookup("first")
	recvHit(t, aQueries)
	lookup("again")
	if n := len(aQueries); n != 0 {
		t.Fatalf("a fresh address was asked for %d more times, want 0", n)
	}
	clk.advance(fwdBootstrapTTL)
	lookup("after it expired")
	recvHit(t, aQueries)
}

// A name the bootstrap servers cannot resolve fails the exchange.
func TestFwdBootstrapFailureFailsTheExchange(t *testing.T) {
	bootAddr, _ := fwdBootstrapServer(t)
	clk := newFwdFakeClock()
	server := fwdServer{host: "missing.test", port: 853, transports: []fwdTransport{fwdDoT}}
	r := fwdTestRoute(t, fwdTestConfig(clk, nil, newFwdBootstrap([]netip.AddrPort{bootAddr}, clk.clock())), server)
	ctx := fwdCtx(t)

	reply, err := r.exchange(ctx, buildQuery(t, 0x6666, "www.example.", true))

	if ctx.Err() != nil {
		t.Fatal("STUCK/ENVIRONMENT: the exchange outlived the watchdog")
	}
	if err == nil {
		t.Fatalf("exchange = %x, want an error for an upstream name that does not resolve", reply)
	}
}
