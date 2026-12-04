package dns

import (
	"context"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
)

// Scenario (#4303): the Outpost hands a socket the gateway does not serve (here DoT, which the Config leaves off). When Core
// applies the same Config again, the gateway keeps serving: it restarts only when the Outpost hands other sockets than its start
// was handed, never because it serves fewer than it was handed.
func TestAnUnchangedConfigKeepsAGatewayThatServesFewerSocketsThanItWasHanded(t *testing.T) {
	r := newApplyRig(t)
	r.binder.wants = func() []dnslisten.Want {
		return []dnslisten.Want{{Kind: "udp+tcp", Host: "127.0.0.1"}, {Kind: "dot", Host: "127.0.0.1"}}
	}
	cfg := testConfig("127.0.0.1:5308")
	r.g.Apply(cfg)
	within(t, "booted", func() bool { return slices.Contains(r.seen(), "booted") })

	same := *cfg
	r.g.Apply(&same)
	next := *cfg // a forwarding change, served in place, marks that the Apply before it was taken
	next.Forward = forward.Config{Unbound: true, CacheSize: 10, CacheMax: time.Minute}
	r.g.Apply(&next)
	within(t, "the forwarding change served", func() bool {
		r.g.mu.Lock()
		defer r.g.mu.Unlock()
		return r.g.served == &next
	})
	if got := strings.Count(strings.Join(r.seen(), ","), "booted"); got != 1 {
		t.Errorf("events %v: want no restart", r.seen())
	}
}

// pairBinder hands half a plain DNS pair (a TCP socket whose UDP half is missing) beside a whole pair.
type pairBinder struct{ t *testing.T }

func (b pairBinder) Up(context.Context) ([]Socket, map[string]string, error) {
	file := func(c interface {
		File() (*os.File, error)
		Close() error
	}) *os.File {
		f, err := c.File()
		_ = c.Close()
		if err != nil {
			b.t.Fatal(err)
		}
		return f
	}
	half, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.t.Fatal(err)
	}
	tcp, udp, err := dnslisten.ListenPlain("127.0.0.1", 0)
	if err != nil {
		b.t.Fatal(err)
	}
	return []Socket{
		{Kind: "tcp", Addr: half.Addr().String(), File: file(half)},
		{Kind: "tcp", Addr: tcp.Addr().String(), File: file(tcp)},
		{Kind: "udp", Addr: udp.LocalAddr().String(), File: file(udp)},
	}, nil, nil
}

func (pairBinder) Down(context.Context) {}

// Half a plain DNS pair is no listener: the start drops it and serves the whole pair beside it.
func TestHalfAPlainPairHandedOverIsDroppedAndTheRestServed(t *testing.T) {
	srv, _, _ := startHealthy(t, echoOpen, func(cfg *config) { cfg.binder = pairBinder{t} })
	if len(srv.served) != 1 {
		t.Errorf("served %v, want the whole pair alone", srv.served)
	}
}
