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
