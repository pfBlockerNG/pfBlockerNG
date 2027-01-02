package forward

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

type scheduledReply struct {
	after  time.Duration
	answer answerer
}

func (c scheduledReply) exchange(ctx context.Context, wire []byte) ([]byte, error) {
	timer := time.NewTimer(c.after)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		if c.answer == nil {
			return nil, context.DeadlineExceeded
		}
		return reply(c.answer, wire), nil
	}
}

func (scheduledReply) close() {}

type dynamicClient func(ctx context.Context, wire []byte) ([]byte, error)

func (f dynamicClient) exchange(ctx context.Context, wire []byte) ([]byte, error) {
	return f(ctx, wire)
}
func (dynamicClient) close() {}

// Scenario (#6843): an eligible second server may answer while the first is still pending.
func TestSecondServerDelay(t *testing.T) {
	const delay = 10 * time.Millisecond
	const slow = 5 * delay
	type start struct {
		server netip.Addr
		at     time.Duration
	}
	first, second := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	good, refused := aRecord("192.0.2.50", 60), rcodeOnly(dnsmessage.RCodeRefused, false, 0, 0)
	for _, tc := range []struct {
		name      string
		delay     time.Duration
		first     scheduledReply
		second    scheduledReply
		transport Transport
		want      []start
		winner    string
	}{
		{"second answers before slow first", delay, scheduledReply{slow, good}, scheduledReply{0, aRecord("192.0.2.51", 60)}, UDP, []start{{first, 0}, {second, delay}}, "192.0.2.51"},
		{"fast first never sends a duplicate", delay, scheduledReply{0, good}, scheduledReply{0, good}, UDP, []start{{first, 0}}, "192.0.2.50"},
		{"zero asks one server at a time", 0, scheduledReply{slow, good}, scheduledReply{0, good}, UDP, []start{{first, 0}}, "192.0.2.50"},
		{"last-resort reply waits for a good answer", delay, scheduledReply{slow, good}, scheduledReply{0, refused}, UDP, []start{{first, 0}, {second, delay}}, "192.0.2.50"},
		{"encrypted first does not overlap plain DNS", delay, scheduledReply{slow, nil}, scheduledReply{0, good}, DoT, []start{{first, 0}, {second, slow}}, "192.0.2.50"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newRouter(t, Config{SecondServerDelay: tc.delay, Servers: []Server{
					{Transport: tc.transport, Addr: netip.AddrPortFrom(first, 0), Host: "first.example"},
					{Transport: UDP, Addr: netip.AddrPortFrom(second, 0)},
				}}, newClock(), Seams{})
				started := make(chan start, 2)
				begin := time.Now()
				r.dial = func(_ Server, addr netip.Addr, _ time.Duration, _ *tls.Config) client {
					started <- start{addr, time.Since(begin)}
					if addr == first {
						return tc.first
					}
					return tc.second
				}
				m := ask(t, r, query(t, "test.example.", dnsmessage.TypeA, false, false))
				synctest.Wait()
				close(started)
				var got []start
				for at := range started {
					got = append(got, at)
				}
				if !slices.Equal(got, tc.want) {
					t.Errorf("started %v, want %v", got, tc.want)
				}
				if m.RCode != dnsmessage.RCodeSuccess || len(m.Answers) != 1 {
					t.Fatalf("reply %+v, want a usable address answer", m)
				}
				addr := m.Answers[0].Body.(*dnsmessage.AResource).A
				if got := netip.AddrFrom4(addr).String(); got != tc.winner {
					t.Errorf("reply address %s, want %s", got, tc.winner)
				}
				if tc.first.answer != nil && r.def.upstreams[0].state().LastError != "" {
					t.Errorf("first server state %+v, want no failure recorded", r.def.upstreams[0].state())
				}
			})
		})
	}
}

// When both overlapping attempts yield last-resort replies, the next server tried in order may supply the answer.
func TestSecondServerTraceNamesTheSelectedReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const delay = 10 * time.Millisecond
		servers := []Server{
			{Transport: UDP, Addr: netip.MustParseAddrPort("192.0.2.1:53")},
			{Transport: UDP, Addr: netip.MustParseAddrPort("192.0.2.2:53")},
			{Transport: UDP, Addr: netip.MustParseAddrPort("192.0.2.3:53")},
		}
		r := newRouter(t, Config{SecondServerDelay: delay, Servers: servers}, newClock(), Seams{})
		r.dial = func(s Server, _ netip.Addr, _ time.Duration, _ *tls.Config) client {
			switch s {
			case servers[0]:
				return scheduledReply{3 * delay, rcodeOnly(dnsmessage.RCodeServerFailure, false, 0, 0)}
			case servers[1]:
				return scheduledReply{0, rcodeOnly(dnsmessage.RCodeRefused, false, 0, 0)}
			default:
				return scheduledReply{0, aRecord("192.0.2.50", 60)}
			}
		}
		tracer := r.Tracer()
		defer tracer.Close()
		wire, hop := tracer.Exchange(context.Background(), query(t, "test.example.", dnsmessage.TypeA, false, false), nil)
		if len(wire) == 0 || Rcode(wire) != "NOERROR" {
			t.Fatalf("reply %x, want a usable address answer", wire)
		}
		if len(hop.Servers) != len(servers) || hop.SelectedServer != servers[2].String() {
			t.Errorf("trace %+v, want three attempts and the selected server %s", hop, servers[2])
		}
	})
}

func TestSecondServerDelayAfterAnImmediateFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const delay = 10 * time.Millisecond
		servers := []Server{
			{Transport: UDP, Addr: netip.MustParseAddrPort("192.0.2.1:53")},
			{Transport: UDP, Addr: netip.MustParseAddrPort("192.0.2.2:53")},
			{Transport: UDP, Addr: netip.MustParseAddrPort("192.0.2.3:53")},
		}
		r := newRouter(t, Config{SecondServerDelay: delay, Servers: servers}, newClock(), Seams{})
		r.dial = func(s Server, _ netip.Addr, _ time.Duration, _ *tls.Config) client {
			switch s {
			case servers[0]:
				return scheduledReply{0, rcodeOnly(dnsmessage.RCodeServerFailure, false, 0, 0)}
			case servers[1]:
				return scheduledReply{2 * delay, aRecord("192.0.2.50", 60)}
			default:
				return scheduledReply{0, aRecord("192.0.2.51", 60)}
			}
		}
		for _, want := range []string{"192.0.2.51", "192.0.2.50"} {
			m := ask(t, r, query(t, "test.example.", dnsmessage.TypeA, false, false))
			if len(m.Answers) != 1 {
				t.Fatalf("reply %+v, want one address answer", m)
			}
			addr := m.Answers[0].Body.(*dnsmessage.AResource).A
			if got := netip.AddrFrom4(addr).String(); got != want {
				t.Errorf("reply address %s, want %s (the immediate next query may not overlap again)", got, want)
			}
		}
	})
}

func TestCanceledBootstrapDoesNotExtendStaleAddresses(t *testing.T) {
	querySeen := make(chan struct{}, 1)
	boot := newPlainServer(t, func(_ dnsmessage.Message) dnsmessage.Message {
		select {
		case querySeen <- struct{}{}:
		default:
		}
		return dnsmessage.Message{} // never answers the query
	})
	r := newRouter(t, Config{
		Servers:   []Server{{Transport: DoT, Host: "r.example"}},
		Bootstrap: []netip.AddrPort{boot.addr},
	}, newClock(), Seams{})
	u := r.def.upstreams[0]
	stale := r.now().Add(-time.Minute)
	u.addrs, u.addrsUntil = []netip.Addr{netip.MustParseAddr("192.0.2.1")}, stale

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan []netip.Addr, 1)
	go func() { finished <- u.addresses(ctx) }()
	recv(t, "bootstrap query", querySeen)
	cancel()
	if got := recv(t, "canceled bootstrap", finished); len(got) != 0 {
		t.Errorf("addresses after cancellation %v, want none", got)
	}
	if u.addrsUntil != stale {
		t.Errorf("the stale addresses now expire at %s, want %s", u.addrsUntil, stale)
	}
}

func TestSecondServerLogsSampleTheSelectedServer(t *testing.T) {
	r := newRouter(t, Config{
		Servers: []Server{{Transport: UDP, Addr: netip.MustParseAddrPort("192.0.2.1:53")}},
	}, newClock(), Seams{})
	var logs []string
	r.logf = func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	server := r.def.upstreams[0]
	r.def.recordSecondServerResult(server)
	r.def.recordSecondServerResult(server)
	if len(logs) != 1 || !strings.Contains(logs[0], server.s.String()) {
		t.Errorf("overlap log %q, want one entry naming %s", logs, server.s)
	}
}

func TestSecondServerDelayDoesNotOverlapWithARestingServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const delay = 10 * time.Millisecond
		first, second := netip.MustParseAddrPort("192.0.2.1:53"), netip.MustParseAddrPort("192.0.2.2:53")
		r := newRouter(t, Config{SecondServerDelay: delay, Servers: []Server{
			{Transport: UDP, Addr: first}, {Transport: UDP, Addr: second},
		}}, newClock(), Seams{})
		r.def.upstreams[1].downUntil = r.now().Add(downFor)
		var askedSecond bool
		r.dial = func(s Server, _ netip.Addr, _ time.Duration, _ *tls.Config) client {
			if s.Addr == second {
				askedSecond = true
			}
			return scheduledReply{2 * delay, aRecord("192.0.2.50", 60)}
		}
		ask(t, r, query(t, "test.example.", dnsmessage.TypeA, false, false))
		synctest.Wait()
		if askedSecond {
			t.Error("asked a server still resting while the healthy server answered")
		}
	})
}

func TestSecondServerDelayDynamicEMA(t *testing.T) {
	const (
		floor   = 100 * time.Millisecond
		timeout = 5 * time.Second
	)
	var b routeEMA

	// Cold start: fewer than 4 samples uses the configured floor even if early samples are slow.
	for i := range 3 {
		b.observe(600 * time.Millisecond)
		if got := b.delay(floor, timeout); got != floor {
			t.Fatalf("cold start sample %d: delay = %v, want floor %v", i+1, got, floor)
		}
	}

	// Once enough high-latency samples arrive (satellite link ~600 ms), delay adapts to 2 * EMA.
	b.observe(600 * time.Millisecond)
	if got, want := b.delay(floor, timeout), 1200*time.Millisecond; got != want {
		t.Fatalf("satellite EMA delay = %v, want %v", got, want)
	}

	// Extreme latency clamps safely below per-attempt timeout (3/4 * timeout).
	var slow routeEMA
	for range secondServerEmaMinSamples {
		slow.observe(3 * time.Second)
	}
	if got, want := slow.delay(floor, timeout), timeout*3/4; got != want {
		t.Fatalf("clamped delay = %v, want %v", got, want)
	}

	// Fast link (15 ms) stays clamped at the configured floor (100 ms).
	var fast routeEMA
	for range secondServerEmaMinSamples + 4 {
		fast.observe(15 * time.Millisecond)
	}
	if got := fast.delay(floor, timeout); got != floor {
		t.Fatalf("fast link delay = %v, want floor %v", got, floor)
	}
}

func TestSecondServerSatelliteLinkAvoidsSpuriousHedgingAndIgnoresErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			floor   = 100 * time.Millisecond
			satRTT  = 550 * time.Millisecond
			stall   = 2500 * time.Millisecond
			timeout = 5 * time.Second
		)
		first, second := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
		good := aRecord("192.0.2.50", 60)
		alt := aRecord("192.0.2.51", 60)
		refused := rcodeOnly(dnsmessage.RCodeRefused, false, 0, 0)

		r := newRouter(t, Config{
			SecondServerDelay: floor,
			Timeout:           timeout,
			Servers: []Server{
				{Transport: UDP, Addr: netip.AddrPortFrom(first, 0)},
				{Transport: UDP, Addr: netip.AddrPortFrom(second, 0)},
			},
		}, newClock(), Seams{})

		// Warm the EMA with 4 good 550 ms replies on a satellite link.
		firstReply := &scheduledReply{satRTT, good}
		secondReply := &scheduledReply{satRTT, alt}
		var secondAsked int
		r.dial = func(_ Server, addr netip.Addr, _ time.Duration, _ *tls.Config) client {
			if addr == first {
				return firstReply
			}
			return dynamicClient(func(ctx context.Context, wire []byte) ([]byte, error) {
				secondAsked++
				return secondReply.exchange(ctx, wire)
			})
		}

		for i := range secondServerEmaMinSamples {
			ask(t, r, query(t, fmt.Sprintf("warm%d.example.", i), dnsmessage.TypeA, false, false))
			synctest.Wait()
		}

		// Normal 550 ms query on the warmed satellite link must NOT hedge (2 * 550ms = 1100ms > 550ms).
		before := secondAsked
		ask(t, r, query(t, "normal-sat.example.", dnsmessage.TypeA, false, false))
		synctest.Wait()
		if secondAsked != before {
			t.Fatalf("normal satellite query hedged (%d extra queries), want 0", secondAsked-before)
		}

		// Errors / REFUSED / timeouts must NOT poison the EMA.
		emaBefore := r.def.ema.delay(floor, timeout)
		*firstReply = scheduledReply{2 * time.Second, nil}
		*secondReply = scheduledReply{0, refused}
		r.Exchange(context.Background(), query(t, "err.example.", dnsmessage.TypeA, false, false), nil)
		synctest.Wait()
		if got := r.def.ema.delay(floor, timeout); got != emaBefore {
			t.Fatalf("failed/refused query changed EMA delay from %v to %v", emaBefore, got)
		}
		// Reset health on first server after the deliberate error test so it stays primary.
		r.def.upstreams[0].downUntil = time.Time{}

		// A genuinely stalled query (2500 ms) still hedges at ~1100 ms and gets the fast second answer.
		*firstReply = scheduledReply{stall, good}
		*secondReply = scheduledReply{10 * time.Millisecond, alt}
		time.Sleep(secondServerInterval)
		begin := time.Now()
		m := ask(t, r, query(t, "stalled-sat.example.", dnsmessage.TypeA, false, false))
		elapsed := time.Since(begin)
		synctest.Wait()
		if len(m.Answers) != 1 || netip.AddrFrom4(m.Answers[0].Body.(*dnsmessage.AResource).A).String() != "192.0.2.51" {
			t.Fatalf("stalled query reply = %+v, want second server 192.0.2.51", m)
		}
		if elapsed >= stall {
			t.Fatalf("stalled query took %v, expected hedge well before %v", elapsed, stall)
		}
	})
}

func TestSecondServerEMAUsesWinningAttemptDuration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			floor       = 100 * time.Millisecond
			primaryWait = 500 * time.Millisecond
			secondRTT   = 8 * time.Millisecond
			timeout     = 5 * time.Second
		)
		first, second := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
		r := newRouter(t, Config{
			SecondServerDelay: floor,
			Timeout:           timeout,
			Servers: []Server{
				{Transport: UDP, Addr: netip.AddrPortFrom(first, 0)},
				{Transport: UDP, Addr: netip.AddrPortFrom(second, 0)},
			},
		}, newClock(), Seams{})
		r.dial = func(_ Server, addr netip.Addr, _ time.Duration, _ *tls.Config) client {
			if addr == first {
				return scheduledReply{primaryWait, aRecord("192.0.2.50", 60)}
			}
			return scheduledReply{secondRTT, aRecord("192.0.2.51", 60)}
		}

		for i := range secondServerEmaMinSamples {
			time.Sleep(secondServerInterval) // allow budget token refill between lookups
			m := ask(t, r, query(t, fmt.Sprintf("hedge%d.example.", i), dnsmessage.TypeA, false, false))
			synctest.Wait()
			if got := netip.AddrFrom4(m.Answers[0].Body.(*dnsmessage.AResource).A).String(); got != "192.0.2.51" {
				t.Fatalf("lookup %d winner = %s, want secondary 192.0.2.51", i, got)
			}
		}

		// EMA must reflect the secondary's 8 ms response time (not 108 ms total lookup time),
		// so 2*EMA = 16 ms stays clamped at the 100 ms floor instead of inflating to 216 ms.
		r.def.ema.mu.Lock()
		gotEMA := r.def.ema.ema
		r.def.ema.mu.Unlock()
		if gotEMA != secondRTT {
			t.Fatalf("EMA = %v, want secondary attempt duration %v (not total lookup %v)", gotEMA, secondRTT, floor+secondRTT)
		}
		if gotDelay := r.def.ema.delay(floor, timeout); gotDelay != floor {
			t.Fatalf("delay = %v, want floor %v", gotDelay, floor)
		}
	})
}

func TestSecondServerSequentialPathWarmsEMAAndIgnoresUnusableReplies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			floor   = 100 * time.Millisecond
			rtt     = 400 * time.Millisecond
			timeout = 5 * time.Second
		)
		only := netip.MustParseAddr("192.0.2.1")
		current := &scheduledReply{rtt, aRecord("192.0.2.50", 60)}
		r := newRouter(t, Config{
			SecondServerDelay: floor,
			Timeout:           timeout,
			Servers:           []Server{{Transport: UDP, Addr: netip.AddrPortFrom(only, 0)}},
		}, newClock(), Seams{})
		r.dial = func(_ Server, _ netip.Addr, _ time.Duration, _ *tls.Config) client { return current }

		for i := range 4 {
			ask(t, r, query(t, fmt.Sprintf("seq%d.example.", i), dnsmessage.TypeA, false, false))
			synctest.Wait()
		}
		if got, want := r.def.ema.delay(floor, timeout), 2*rtt; got != want {
			t.Fatalf("sequential EMA delay = %v, want %v", got, want)
		}

		*current = scheduledReply{2 * time.Second, rcodeOnly(dnsmessage.RCodeServerFailure, false, 0, 0)}
		r.Exchange(context.Background(), query(t, "seq-err.example.", dnsmessage.TypeA, false, false), nil)
		synctest.Wait()
		if got, want := r.def.ema.delay(floor, timeout), 2*rtt; got != want {
			t.Fatalf("unusable sequential reply changed EMA delay to %v, want %v", got, want)
		}
	})
}

// Issue #6843: a server that stays silent until its timeout is counted as failed, as without the overlap.
func TestASilentFirstServerIsStillMarkedDown(t *testing.T) {
	for name, delay := range map[string]time.Duration{"one at a time": 0, "overlap": 100 * time.Millisecond} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				first := netip.MustParseAddr("192.0.2.1")
				r := newRouter(t, Config{SecondServerDelay: delay, Servers: []Server{
					{Transport: UDP, Addr: netip.AddrPortFrom(first, 53)},
					{Transport: UDP, Addr: netip.MustParseAddrPort("192.0.2.2:53")},
				}}, newClock(), Seams{})
				r.dial = func(_ Server, a netip.Addr, _ time.Duration, _ *tls.Config) client {
					if a == first {
						return scheduledReply{2 * time.Second, nil}
					}
					return scheduledReply{5 * time.Millisecond, aRecord("192.0.2.51", 60)}
				}
				var total, last time.Duration
				for range 200 {
					begin := time.Now()
					ask(t, r, query(t, "test.example.", dnsmessage.TypeA, false, false))
					last = time.Since(begin)
					total += last
					time.Sleep(time.Second)
				}
				st := r.def.upstreams[0].state()
				t.Logf("200 lookups: %v waited, the last one %v, server up=%v lastError=%q", total, last, st.Up, st.LastError)
				if st.Up {
					t.Error("the silent server is still first in line and shown as up")
				}
			})
		})
	}
}

// Issue #6843: a slow domain-override route must not raise the default route's hedge delay.
func TestSecondServerEMAIsPerRoute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			floor   = 100 * time.Millisecond
			timeout = 5 * time.Second
		)
		defFirst := netip.MustParseAddr("192.0.2.1")
		defSecond := netip.MustParseAddr("192.0.2.2")
		corp := netip.MustParseAddr("192.0.2.3")
		r := newRouter(t, Config{
			SecondServerDelay: floor,
			Timeout:           timeout,
			Servers: []Server{
				{Transport: UDP, Addr: netip.AddrPortFrom(defFirst, 53)},
				{Transport: UDP, Addr: netip.AddrPortFrom(defSecond, 53)},
			},
			Domains: []DomainRoute{{
				Domain:  "corp.example",
				Servers: []Server{{Transport: UDP, Addr: netip.AddrPortFrom(corp, 53)}},
			}},
		}, newClock(), Seams{})
		r.dial = func(_ Server, a netip.Addr, _ time.Duration, _ *tls.Config) client {
			switch a {
			case defFirst:
				return scheduledReply{200 * time.Millisecond, aRecord("192.0.2.50", 60)}
			case defSecond:
				return scheduledReply{5 * time.Millisecond, aRecord("192.0.2.51", 60)}
			default:
				return scheduledReply{400 * time.Millisecond, aRecord("192.0.2.52", 60)}
			}
		}

		// Four slow replies on corp.example warm corp.example's EMA to 400 ms (delay = 800 ms).
		for i := range 4 {
			ask(t, r, query(t, fmt.Sprintf("host%d.corp.example.", i), dnsmessage.TypeA, false, false))
			synctest.Wait()
		}

		// Default route must still hedge at 100 ms and receive defSecond's 5 ms answer (192.0.2.51).
		time.Sleep(secondServerInterval)
		m := ask(t, r, query(t, "public.example.", dnsmessage.TypeA, false, false))
		synctest.Wait()
		if got := netip.AddrFrom4(m.Answers[0].Body.(*dnsmessage.AResource).A).String(); got != "192.0.2.51" {
			t.Fatalf("default route winner = %s, want second server 192.0.2.51 (corp.example poisoned default route EMA)", got)
		}
	})
}

// An "auto" first server whose first transport is silent still answers over the next one when the second server does not.
func TestAnAutoFirstServerReachesItsNextTransport(t *testing.T) {
	for name, delay := range map[string]time.Duration{"one at a time": 0, "overlap": 100 * time.Millisecond} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				first := netip.MustParseAddr("192.0.2.1")
				r := newRouter(t, Config{SecondServerDelay: delay, Timeout: 5 * time.Second, Servers: []Server{
					{Transport: Auto, Addr: netip.AddrPortFrom(first, 0), Host: "first.example"},
					{Transport: DoT, Addr: netip.MustParseAddrPort("192.0.2.2:853"), Host: "second.example"},
				}}, newClock(), Seams{})
				silent := Auto.order()[0]
				r.dial = func(s Server, a netip.Addr, timeout time.Duration, _ *tls.Config) client {
					if a == first && s.Transport != silent {
						return scheduledReply{20 * time.Millisecond, aRecord("192.0.2.50", 60)}
					}
					return scheduledReply{timeout, nil}
				}
				ctx, cancel := context.WithTimeout(context.Background(), 11*time.Second)
				defer cancel()
				begin := time.Now()
				got := r.Exchange(ctx, query(t, "test.example.", dnsmessage.TypeA, false, false), nil)
				t.Logf("answered=%v after %v, first %+v", got != nil && Rcode(got) == "NOERROR", time.Since(begin), r.def.upstreams[0].state())
				if got == nil || Rcode(got) != "NOERROR" {
					t.Error("no answer, though the first server answers over its next transport")
				}
			})
		})
	}
}

// Issue #6843: a silent first server with multiple addresses or transports is still marked down when hedged.
func TestASilentMultiAddressFirstServerIsMarkedDown(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tr    Transport
		addrs []string
		delay time.Duration
	}{
		{"auto/0", Auto, []string{"192.0.2.1"}, 0},
		{"auto/100", Auto, []string{"192.0.2.1"}, 100 * time.Millisecond},
		{"dot2/0", DoT, []string{"192.0.2.1", "192.0.2.3"}, 0},
		{"dot2/100", DoT, []string{"192.0.2.1", "192.0.2.3"}, 100 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				second := netip.MustParseAddr("192.0.2.2")
				r := newRouter(t, Config{SecondServerDelay: tc.delay, Timeout: 5 * time.Second, Servers: []Server{
					{Transport: tc.tr, Host: "first.example"},
					{Transport: DoT, Addr: netip.AddrPortFrom(second, 853), Host: "second.example"},
				}}, newClock(), Seams{})
				u := r.def.upstreams[0]
				var as []netip.Addr
				for _, a := range tc.addrs {
					as = append(as, netip.MustParseAddr(a))
				}
				u.mu.Lock()
				u.addrs, u.addrsUntil = as, time.Now().Add(240*time.Hour)
				u.mu.Unlock()
				r.dial = func(_ Server, a netip.Addr, timeout time.Duration, _ *tls.Config) client {
					if a == second {
						return scheduledReply{5 * time.Millisecond, aRecord("192.0.2.51", 60)}
					}
					return scheduledReply{timeout, nil}
				}
				down := -1
				for i := range 100 {
					ctx, c := context.WithTimeout(context.Background(), 60*time.Second)
					r.Exchange(ctx, query(t, "test.example.", dnsmessage.TypeA, false, false), nil)
					c()
					time.Sleep(time.Second)
					if down < 0 && !u.state().Up {
						down = i + 1
					}
				}
				st := u.state()
				t.Logf("%s: first marked down after %d lookups; lastError=%q", tc.name, down, st.LastError)
				if down < 0 {
					t.Fatalf("silent first server was never marked down (lastError=%q)", st.LastError)
				}
				if !strings.Contains(st.LastError, "context deadline exceeded") {
					t.Errorf("lastError = %q, want context deadline exceeded", st.LastError)
				}
			})
		})
	}
}
