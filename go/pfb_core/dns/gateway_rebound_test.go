package dns

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
)

// unansweredProbeBinder does not answer the gateway's first rebound check; at the next it binds anew, so it hands other sockets.
type unansweredProbeBinder struct {
	*heldBinder
	ups atomic.Int32
}

func (b *unansweredProbeBinder) Up(ctx context.Context) ([]Socket, map[string]string, error) {
	switch b.ups.Add(1) {
	case 2:
		return nil, nil, errors.New("the Outpost did not answer")
	case 3:
		b.mu.Lock()
		for _, s := range b.held {
			_ = s.File.Close()
		}
		b.held = nil
		b.mu.Unlock()
	}
	return b.heldBinder.Up(ctx)
}

// Scenario (#4303): the Outpost does not answer the rebound check of an unchanged Config. The gateway keeps serving and asks
// again later: what the Outpost hands by then is served, with no other apply.
func TestAReboundCheckTheOutpostDidNotAnswerIsAskedAgain(t *testing.T) {
	r := newApplyRig(t)
	r.g.binder = &unansweredProbeBinder{heldBinder: r.binder}
	cfg := testConfig("127.0.0.1:5308")
	r.g.Apply(cfg)
	within(t, "booted", func() bool { return slices.Contains(r.seen(), "booted") })

	same := *cfg
	r.g.Apply(&same)
	within(t, "the check asked again", func() bool { return slices.Contains(r.seen(), "timer "+testRetryDelay.String()) })
	r.fires[testRetryDelay] <- time.Now()

	within(t, "the restart for the sockets handed now", func() bool {
		return strings.Count(strings.Join(r.seen(), ","), "booted") == 2
	})
}

// halfPairBinder hands at the gateway's start plain DNS's TCP half alone on one address, beside a whole pair (the Outpost could
// not copy the UDP half); from then on, both halves.
type halfPairBinder struct {
	held []Socket // the whole pair, then the pair whose UDP half is missing at first
	ups  atomic.Int32
}

func (b *halfPairBinder) Up(context.Context) ([]Socket, map[string]string, error) {
	hand := b.held
	if b.ups.Add(1) == 1 {
		hand = hand[:3]
	}
	var out []Socket
	for _, s := range hand {
		f, err := dupFile(s.File)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, Socket{Kind: s.Kind, Addr: s.Addr, File: f})
	}
	return out, nil, nil
}

func (*halfPairBinder) Down(context.Context) {}

// Scenario (#4303): the gateway started on a whole pair and half of another, which it does not serve. When the Outpost hands
// both halves of that pair, the gateway restarts to serve it: the half it was handed is not the pair.
func TestAPairWhoseHalfAloneWasHandedIsServedOnceBothHalvesCome(t *testing.T) {
	r := newApplyRig(t)
	b := &halfPairBinder{}
	for range 2 {
		tcp, udp, err := dnslisten.ListenPlain("127.0.0.1", 0)
		if err != nil {
			t.Fatal(err)
		}
		tf, _ := tcp.File()
		uf, _ := udp.File()
		_, _ = tcp.Close(), udp.Close()
		addr := tcp.Addr().String()
		b.held = append(b.held, Socket{Kind: "tcp", Addr: addr, File: tf}, Socket{Kind: "udp", Addr: addr, File: uf})
	}
	t.Cleanup(func() {
		for _, s := range b.held {
			_ = s.File.Close()
		}
	})
	r.g.binder = b
	cfg := testConfig("127.0.0.1:5308")
	r.g.Apply(cfg)
	within(t, "booted", func() bool { return slices.Contains(r.seen(), "booted") })

	same := *cfg
	r.g.Apply(&same)

	within(t, "the restart for the whole pair", func() bool {
		return strings.Count(strings.Join(r.seen(), ","), "booted") == 2
	})
}
