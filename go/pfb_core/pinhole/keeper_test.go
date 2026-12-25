package pinhole

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// outpost stands in for the Outpost and its firewall.
type outpost struct {
	mu         sync.Mutex
	interfaces []string
	monitor    bool
	enforce    bool
	open       map[key]time.Time // until when; a pf table would keep no time
	ops        []string
	delay      time.Duration // what each request takes
	err        error
	only       string             // the operation that err is for; "": each
	replaced   link.PinholeChange // the last replace
}

func (o *outpost) ask(ctx context.Context, op string, c link.PinholeChange) ([]link.Pinhole, error) {
	o.mu.Lock()
	delay := o.delay
	o.ops = append(o.ops, op)
	o.mu.Unlock()
	select {
	case <-time.After(delay):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.err != nil && (o.only == "" || o.only == op) {
		return nil, o.err
	}
	switch op {
	case link.PinholesList:
		var all []link.Pinhole
		for k, until := range o.open {
			all = append(all, link.Pinhole{Client: k.client, Shared: k.shared, Destination: k.destination, Seconds: int(time.Until(until) / time.Second)})
		}
		return all, nil
	case link.PinholesReplace:
		o.replaced = c
		o.interfaces, o.monitor, o.enforce, o.open = c.Interfaces, len(c.Monitor) > 0, len(c.Enforce) > 0, map[key]time.Time{}
	case link.PinholesPatch:
		if len(o.interfaces) == 0 {
			return nil, errors.New("not set up")
		}
	}
	for _, p := range c.Close {
		delete(o.open, key{p.Shared, p.Client, p.Destination})
	}
	for _, p := range c.Open {
		o.open[key{p.Shared, p.Client, p.Destination}] = time.Now().Add(time.Duration(p.Seconds) * time.Second)
	}
	return nil, nil
}

func (o *outpost) set(f func(o *outpost)) {
	o.mu.Lock()
	defer o.mu.Unlock()
	f(o)
}

// asked are the operations asked for since the last call.
func (o *outpost) asked() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	ops := strings.Join(o.ops, " ")
	o.ops = nil
	return ops
}

func (o *outpost) pairs() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := []string{}
	for k := range o.open {
		who := k.shared
		if k.client.IsValid() {
			who += k.client.String()
		}
		out = append(out, who+">"+k.destination.String())
	}
	slices.Sort(out)
	return out
}

type kept struct {
	*Keeper
	t    *testing.T
	o    *outpost
	stop context.CancelFunc
	logs []string
	told []string // what the user was told; "": that it is over
	mu   sync.Mutex
	// the neighbour table: the MAC address of each address
	macs map[netip.Addr]string
	on   map[string]string       // the interface of each MAC address
	wait func(client netip.Addr) // what a look at it waits for; nil: nothing
}

// keeping runs test with a Keeper over a fresh outpost, in a bubble of its own where time is not real.
func keeping(t *testing.T, test func(k *kept)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		k := &kept{t: t, o: &outpost{open: map[key]time.Time{}}}
		k.start()
		defer func() { k.stop() }()
		test(k)
	})
}

func (k *kept) start() {
	ctx, stop := context.WithCancel(context.Background())
	k.stop = stop
	k.Keeper = NewKeeper(ctx, k.o.ask, k.look, func(format string, args ...any) {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.logs = append(k.logs, fmt.Sprintf(format, args...))
	}, func(text string) {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.told = append(k.told, text)
	})
}

// Protect is the Keeper's, with nothing exempt.
func (k *kept) Protect(interfaces []string, monitor bool) {
	p := Protection{Interfaces: slices.Clone(interfaces)}
	if monitor {
		p.Monitor = link.Everyone()
	}
	k.Keeper.Protect(p)
}

func (k *kept) look(client netip.Addr) func() Device {
	if k.wait != nil {
		k.wait(client)
	}
	return func() Device {
		if k.order.TryLock() {
			k.order.Unlock()
			k.t.Error("a device is told out of order: an older look can undo a newer one")
		}
		d := Device{MAC: k.macs[client], Interface: k.on[k.macs[client]], Addresses: []netip.Addr{client}}
		for a, mac := range k.macs {
			if mac == d.MAC && a != client {
				d.Addresses = append(d.Addresses, a)
			}
		}
		return d
	}
}

func (k *kept) settle() { synctest.Wait() }

// reply is how long the reply to client, with a record of each destination, was held back.
func (k *kept) reply(client netip.Addr, ttl uint32, destinations ...netip.Addr) time.Duration {
	k.t.Helper()
	var rrs []dnsmessage.Resource
	for _, d := range destinations {
		rrs = append(rrs, address(d, ttl))
	}
	began := time.Now()
	if confirmed := k.Reply(client, answers(k.t, rrs...)); confirmed != nil {
		<-confirmed
	}
	return time.Since(began)
}

func (k *kept) wantOpen(when string, want ...string) {
	k.t.Helper()
	k.settle()
	if slices.Sort(want); !slices.Equal(k.o.pairs(), want) {
		k.t.Fatalf("%s: the firewall has %q open, want %q", when, k.o.pairs(), want)
	}
}

func (k *kept) wantAsked(when, want string) {
	k.t.Helper()
	k.settle()
	if got := k.o.asked(); got != want {
		k.t.Fatalf("%s: the Outpost was asked for %q, want %q", when, got, want)
	}
}

const pairA1, pairA2, pairB1 = "10.0.2.3>192.0.2.1", "10.0.2.3>192.0.2.2", "10.0.2.4>192.0.2.1"

var lan = []string{"vtnet1"}

// A reply goes out as soon as the firewall has its addresses, and a repeated lookup asks for nothing and waits for nothing.
func TestAReplyWaitsForItsPinholes(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		k.wantAsked("turned on", "list replace")
		k.o.set(func(o *outpost) { o.delay = 40 * time.Millisecond })
		if held := k.reply(clientA, 60, dest1, dest2); held != 40*time.Millisecond {
			t.Errorf("the reply was held back %v, want the 40ms that the Outpost took", held)
		}
		k.wantOpen("answered", pairA1, pairA2)
		k.o.asked()
		time.Sleep(2 * time.Minute)
		if held := k.reply(clientA, 60, dest1, dest2); held != 0 {
			t.Errorf("a repeated reply was held back %v, want not at all", held)
		}
		k.wantAsked("a repeated lookup", "")
		// a time that the firewall does not hold yet is sent, and nobody waits for it: the pinhole is open
		if held := k.reply(clientA, 3600, dest1); held != 0 {
			t.Errorf("a reply that extends a pinhole was held back %v, want not at all", held)
		}
		time.Sleep(time.Second)
		k.wantAsked("a longer time", "patch")
		k.reply(clientB, 60, dest1)
		k.wantOpen("another client", pairA1, pairA2, pairB1)
	})
}

// A Keeper that pauses after a failure, or has nothing to ask for, stops at once (#5933).
func TestWaitIsOverAtOnceWhenTheKeeperIsIdle(t *testing.T) {
	for _, failure := range []error{nil, errors.New("pf is gone")} {
		keeping(t, func(k *kept) {
			k.o.set(func(o *outpost) { o.err = failure })
			k.Protect(lan, false)
			k.settle()
			began := time.Now()
			k.stop()
			k.Wait()
			if took := time.Since(began); took != 0 { // of the bubble's clock, which moves only while all wait
				t.Errorf("after the answer %v, the stop took %v, want no wait", failure, took)
			}
		})
	}
}

// A look at the neighbours uses the Outpost link too: Wait is not over before it has ended (#5933).
func TestWaitIsOverOnceTheLooksInProgressHaveEnded(t *testing.T) {
	for name, begin := range map[string]func(k *kept){
		"a reply":             func(k *kept) { k.Reply(clientA, answers(t, address(dest1, 60))) },
		"a denied connection": func(k *kept) { k.Denied(clientA) },
	} {
		keeping(t, func(k *kept) {
			k.wait = func(netip.Addr) { time.Sleep(time.Second) }
			k.Protect(lan, false)
			k.settle()
			began := time.Now()
			begin(k)
			k.settle()
			k.stop()
			k.Wait()
			if took := time.Since(began); took != time.Second {
				t.Errorf("%s: Wait was over after %v, want the 1s that the look took", name, took)
			}
		})
	}
}

// Two queries at once for one name both wait for the one pinhole.
func TestASecondReplyWaitsForAPinholeOnItsWay(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		k.settle()
		k.o.set(func(o *outpost) { o.delay = 100 * time.Millisecond })
		first := k.Reply(clientA, answers(t, address(dest1, 60)))
		time.Sleep(30 * time.Millisecond)
		if held := k.reply(clientA, 60, dest1); held != 70*time.Millisecond {
			t.Errorf("the second reply was held back %v, want the 70ms that were left", held)
		}
		<-first
	})
}

// An Outpost that is slow, or fails, holds a reply 250 ms at most, and Core opens the pinhole all the same.
func TestAReplyWaitsNoLongerThanItsLimit(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		k.settle()
		k.o.set(func(o *outpost) { o.delay = 3 * time.Second })
		if held := k.reply(clientA, 60, dest1); held != 250*time.Millisecond {
			t.Errorf("the reply was held back %v, want 250ms", held)
		}
		time.Sleep(3 * time.Second)
		k.wantOpen("later", pairA1)

		k.o.set(func(o *outpost) { o.delay, o.err = 10*time.Millisecond, errors.New("pf is gone") })
		if held := k.reply(clientA, 60, dest2); held != 20*time.Millisecond {
			t.Errorf("the reply was held back %v, want the 20ms that the patch and the replace after it took to fail", held)
		}
		time.Sleep(20 * time.Millisecond)
		if held := k.reply(clientB, 60, dest1); held != 0 {
			t.Errorf("while the Outpost fails, a reply was held back %v, want not at all", held)
		}
		time.Sleep(5 * time.Minute)
		if n := len(k.logs); n != 1 || !strings.Contains(k.logs[0], "pf is gone") {
			t.Errorf("logged %q, want the failure once", k.logs)
		}
		k.o.set(func(o *outpost) { o.err, o.open, o.interfaces = nil, map[key]time.Time{}, nil }) // it comes back with nothing
		time.Sleep(time.Minute + time.Second)
		k.wantOpen("after the failure", pairB1, pairA1, pairA2)
		if n := len(k.logs); n != 2 {
			t.Errorf("logged %q, want its end too", k.logs)
		}
	})
}

// The firewall has a pinhole until its time is over and no longer: 10 minutes past the record's own.
func TestAPinholeClosesWhenItsTimeIsOver(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		k.reply(clientA, 60, dest1)
		k.reply(clientA, 600, dest2)
		time.Sleep(10*time.Minute + 59*time.Second)
		k.wantOpen("before", pairA1, pairA2)
		k.o.asked()
		time.Sleep(3 * time.Second)
		k.wantOpen("after the first", pairA2)
		k.wantAsked("after the first", "patch")
		k.o.set(func(o *outpost) {
			for p, until := range o.open {
				if left := time.Until(until); left < 9*time.Minute { // the firewall's own time ends after Core's
					t.Errorf("the firewall closes %v itself in %v", p, left)
				}
			}
		})
		time.Sleep(9 * time.Minute)
		k.wantOpen("after all")
	})
}

// A Core that starts takes over the pinholes the firewall has; those without a time get the longest one there is.
func TestPinholesOutliveCore(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		k.reply(clientA, 60, dest1)
		k.stop()
		k.settle()
		k.wantOpen("without Core", pairA1)
		k.o.asked()
		k.start()
		k.Protect(lan, false)
		k.wantAsked("Core started", "list replace")
		k.wantOpen("Core started", pairA1)
		time.Sleep(17 * time.Minute)
		k.wantOpen("its time is over")

		k.stop()
		k.o.set(func(o *outpost) { o.open[key{client: clientB, destination: dest1}] = time.Now().Add(time.Second / 2) }) // lists 0 seconds, as pf does
		k.start()
		k.Protect(lan, false)
		time.Sleep(24 * time.Hour)
		k.wantOpen("a day later", pairB1)
		time.Sleep(11 * time.Minute)
		k.wantOpen("and 11 minutes")
	})
}

// A Core that starts before the Outpost can answer never replaces pinholes it has not read.
func TestPinholesAreReadBeforeTheyAreReplaced(t *testing.T) {
	keeping(t, func(k *kept) {
		k.o.set(func(o *outpost) {
			o.open[key{client: clientA, destination: dest1}] = time.Now().Add(time.Hour)
			o.err = errors.New("not yet")
		})
		k.Protect(lan, false)
		time.Sleep(time.Minute)
		k.reply(clientB, 60, dest1)
		if got := k.o.asked(); strings.Trim(strings.ReplaceAll(got, "list", ""), " ") != "" {
			t.Errorf("asked for %q, want list only", got)
		}
		k.o.set(func(o *outpost) { o.err = nil })
		time.Sleep(time.Minute + time.Second)
		k.wantOpen("once it answers", pairA1, pairB1)
	})
}

// Turned off, nothing is left in the firewall and a reply waits for nothing; other interfaces keep the pinholes.
func TestTheProtectedInterfacesChange(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(nil, false)
		k.wantAsked("off from the start", "replace") // what an earlier Core left
		k.reply(clientA, 60, dest1)
		k.Protect(nil, false)
		k.wantAsked("still off", "")
		k.Protect(lan, false)
		k.reply(clientA, 60, dest1)
		k.o.asked()
		k.Protect([]string{"igb0", "vtnet1"}, false)
		k.wantAsked("another interface", "replace")
		k.wantOpen("another interface", pairA1)
		k.Protect(nil, false)
		k.wantOpen("off")
		if k.o.interfaces != nil {
			t.Errorf("off, the interfaces %q are protected", k.o.interfaces)
		}
		if held := k.reply(clientA, 60, dest1); held != 0 {
			t.Errorf("off, a reply was held back %v", held)
		}
		time.Sleep(time.Hour)
		k.Protect(lan, false)
		k.wantOpen("on again")
	})
}

// Monitor changes with the pinholes kept, and every replace says it, also the one after a failure.
func TestMonitorIsPartOfEveryReplace(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, true)
		k.reply(clientA, 60, dest1)
		k.o.asked()
		is := func(when string, want bool) {
			t.Helper()
			if k.o.monitor != want {
				t.Errorf("%s: monitor = %v; want %v", when, k.o.monitor, want)
			}
		}
		is("on", true)
		k.Protect(lan, true)
		k.wantAsked("the same again", "")
		k.Protect(lan, false)
		k.wantAsked("Monitor off", "replace")
		is("Monitor off", false)
		k.wantOpen("Monitor off", pairA1)
		k.Protect(lan, true)
		k.wantAsked("Monitor on", "replace")
		k.o.set(func(o *outpost) { o.open, o.interfaces, o.monitor = map[key]time.Time{}, nil, false })
		k.reply(clientB, 60, dest1)
		k.wantAsked("all is lost", "patch replace")
		is("all is lost", true)
	})
}

// Enforce is asked for as Monitor is, and what became of the rules is known at any time.
func TestEnforceIsPartOfEveryReplaceAndItsStateIsKnown(t *testing.T) {
	keeping(t, func(k *kept) {
		is := func(when, state string, enforce bool) {
			t.Helper()
			k.settle()
			var enforces bool
			k.o.set(func(o *outpost) { enforces = o.enforce })
			if got, _, _ := k.State(); got != state || enforces != enforce {
				t.Errorf("%s: the state is %q, enforcing %v; want %q, %v", when, got, enforces, state, enforce)
			}
		}
		is("at the start, when an earlier Core's rules can still be there", StatePending, false)
		k.Protect(nil, false)
		is("off", StateOff, false)
		k.o.set(func(o *outpost) { o.delay = time.Second })
		k.Keeper.Protect(Protection{Interfaces: lan, Enforce: link.Everyone()})
		is("the rules are on their way", StatePending, false)
		time.Sleep(3 * time.Second)
		is("the rules are there", StateOn, true)
		k.Keeper.Protect(Protection{Interfaces: lan, Enforce: link.Everyone(), Unsettled: true})
		is("it is not known who is exempt", StatePending, true)
		k.Protect(lan, false)
		time.Sleep(500 * time.Millisecond)
		k.Protect(lan, true)
		time.Sleep(time.Second)
		is("the firewall has the rules of before the last change", StatePending, false)
		time.Sleep(time.Second)
		is("Monitor", StateOn, false)
		k.Protect(nil, false)
		is("it is being turned off", StatePending, false)
		k.o.set(func(o *outpost) { o.err = errors.New("busy") })
		time.Sleep(2 * time.Second)
		is("turning it off is refused", StateRefused, false)
		k.o.set(func(o *outpost) { o.err = nil })
		time.Sleep(time.Minute)
		is("off again", StateOff, false)
	})
}

// The user is told of a firewall that keeps refusing the rules, once, and when that is over; not of a failure that passes at once. The first
// success of a run says it too, also when that turns pfB-ZTA off, as an earlier Core may have told of a failure and crashed.
func TestTheUserIsToldThatTheFirewallRefusesTheRules(t *testing.T) {
	keeping(t, func(k *kept) {
		told := func(when string, want ...string) {
			t.Helper()
			k.settle()
			k.mu.Lock()
			defer k.mu.Unlock()
			if len(k.told) != len(want) || !slices.EqualFunc(k.told, want, func(got, want string) bool { return (got == "") == (want == "") && strings.Contains(got, want) }) {
				t.Errorf("%s: the user was told %q; want %q", when, k.told, want)
			}
			k.told = nil
		}
		fails := func(err error) { k.o.set(func(o *outpost) { o.err = err }) }
		k.Protect(lan, false)
		told("the first success", "")
		fails(errors.New("busy"))
		k.Protect(lan, true)
		time.Sleep(5 * time.Second)
		if state, _, why := k.State(); state != StateRefused || why != "busy" {
			t.Errorf("the state is %q, %q; want refused, busy", state, why)
		}
		fails(nil)
		time.Sleep(time.Minute)
		told("a failure that passed")
		fails(errors.New("syntax error"))
		k.Protect(lan, false)
		time.Sleep(time.Hour)
		told("it keeps failing", "syntax error")
		fails(nil)
		time.Sleep(time.Minute + time.Second)
		told("it works again", "")
		fails(errors.New("syntax error"))
		k.Protect(lan, true)
		time.Sleep(time.Hour)
		told("it fails again", "syntax error")
		k.Protect(nil, false)
		time.Sleep(time.Minute)
		told("it is turned off, which fails too")
		fails(nil)
		time.Sleep(time.Minute + time.Second)
		told("it is off", "")
		k.stop()
		k.Wait()
		k.start()
		k.Protect(nil, false)
		told("the next Core finds it off", "")
		k.stop()
		k.Wait()
		k.start()
		k.o.set(func(o *outpost) { o.err, o.only = errors.New("syntax error"), link.PinholesReplace })
		k.Protect(lan, false)
		time.Sleep(time.Hour)
		told("the pinholes can be read, and the rules are refused", "syntax error")
		k.stop()
		k.Wait()
		k.start()
		k.o.set(func(o *outpost) { o.only = link.PinholesList })
		k.Keeper.Protect(Protection{Interfaces: lan, Unsettled: true})
		time.Sleep(time.Hour)
		if state, _, why := k.State(); state != StateRefused || why != "syntax error" {
			t.Errorf("the pinholes cannot be read, and the state is %q, %q; want refused, syntax error", state, why)
		}
		k.o.set(func(o *outpost) { o.err = nil })
		time.Sleep(time.Hour)
		if state, _, why := k.State(); state != StatePending || why != "" {
			t.Errorf("nothing is asked for until it is known who is exempt, and the state is %q, %q; want pending", state, why)
		}
	})
}

// The next pinhole tells Core that the firewall lost them, and Core sends them all.
func TestPinholesThatTheFirewallLostComeBack(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		k.reply(clientA, 60, dest1)
		k.o.asked()
		k.Protect(slices.Clone(lan), false)
		k.wantAsked("the same interfaces again", "")
		k.o.set(func(o *outpost) { o.open, o.interfaces = map[key]time.Time{}, nil })
		k.reply(clientB, 60, dest1)
		k.wantAsked("all is lost", "patch replace")
		k.wantOpen("all is lost", pairA1, pairB1)
	})
}

// A lookup while the firewall closes the same pinhole opens it again, and its reply waits for that.
func TestALookupWhileItsPinholeCloses(t *testing.T) {
	for name, closes := range map[string]func(k *kept){
		"its time is over": func(k *kept) { time.Sleep(11*time.Minute + 50*time.Millisecond) },
		"it made room": func(k *kept) {
			for i := 0; i < maxTotal; i += 256 {
				k.Reply(clientA, answers(t, block(i)...))
				k.settle()
			}
			time.Sleep(150 * time.Millisecond) // the first request took the first block, the second one closes
		},
		"another interface is protected as its time is over": func(k *kept) {
			time.Sleep(11*time.Minute - 300*time.Millisecond)
			k.reply(clientB, 60, dest1) // Core looks for expired pinholes a second later at the earliest
			time.Sleep(300 * time.Millisecond)
			k.Protect([]string{"igb0"}, false)
			time.Sleep(50 * time.Millisecond)
		},
	} {
		t.Run(name, func(t *testing.T) {
			keeping(t, func(k *kept) {
				k.Protect(lan, false)
				k.reply(clientA, 60, dest1)
				k.o.set(func(o *outpost) { o.delay = 100 * time.Millisecond })
				closes(k)
				if held := k.reply(clientA, 30, dest1); held != 150*time.Millisecond {
					t.Errorf("the reply was held back %v, want the 150ms until the pinhole is open again", held)
				}
				if !slices.Contains(k.o.pairs(), pairA1) {
					t.Error("the reply went out and its pinhole is closed")
				}
				time.Sleep(time.Second)
				if k.settle(); !slices.Contains(k.o.pairs(), pairA1) {
					t.Error("the pinhole did not stay open")
				}
			})
		})
	}
}

// block is 256 records from the i-th address on, with a time that ends after a short one's.
func block(i int) (rrs []dnsmessage.Resource) {
	for j := range 256 {
		rrs = append(rrs, address(netip.AddrFrom4([4]byte{198, 18, byte(i / 256), byte(j)}), 600))
	}
	return rrs
}

// Core starting again and again does not extend a pinhole that has a time in the firewall.
func TestRestartsDoNotExtendAPinhole(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		k.reply(clientA, 60, dest1)
		for range 5 {
			time.Sleep(2 * time.Minute)
			k.stop()
			k.settle()
			k.start()
			k.Protect(lan, false)
		}
		k.wantOpen("after 10 minutes", pairA1)
		time.Sleep(50 * time.Second)
		k.wantOpen("before its time is over", pairA1)
		time.Sleep(20 * time.Second)
		k.wantOpen("its time is over")
	})
}

// A lookup before Core has read the firewall's pinholes does not shorten the one that is there.
func TestALookupAsCoreStartsDoesNotShortenAPinhole(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		k.reply(clientA, 3600, dest1)
		k.stop()
		k.settle()
		k.o.set(func(o *outpost) { o.delay = 100 * time.Millisecond })
		k.start()
		k.Protect(lan, false)
		k.reply(clientA, 60, dest1)
		time.Sleep(time.Hour)
		k.wantOpen("an hour later", pairA1)
		time.Sleep(11 * time.Minute)
		k.wantOpen("its time is over")
	})
}

// Turning it off while the Outpost still reads the pinholes for Core leaves nothing.
func TestTurnedOffWhileThePinholesAreRead(t *testing.T) {
	keeping(t, func(k *kept) {
		k.o.set(func(o *outpost) {
			o.open[key{client: clientA, destination: dest1}], o.delay = time.Now().Add(time.Hour), 100*time.Millisecond
		})
		k.Protect(lan, false)
		time.Sleep(50 * time.Millisecond)
		k.Protect(nil, false)
		time.Sleep(time.Second)
		k.wantAsked("turned off", "list replace")
		k.wantOpen("turned off")
	})
}

// Once one reply has waited in vain, no other waits for a hanging Outpost: they would only pile up.
func TestNoReplyWaitsForAnOutpostThatHangs(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		k.settle()
		k.o.set(func(o *outpost) { o.delay = 10 * time.Second })
		k.reply(clientA, 60, dest1)
		if held := k.reply(clientB, 60, dest1); held != 0 {
			t.Errorf("the next reply was held back %v, want not at all", held)
		}
		k.o.set(func(o *outpost) { o.delay = 10 * time.Millisecond })
		time.Sleep(20 * time.Second)
		if held := k.reply(clientB, 60, dest2); held != 10*time.Millisecond {
			t.Errorf("once it answers again, a reply was held back %v, want 10ms", held)
		}
	})
}

// A reply whose pinhole made room before the firewall had it waits for the request on its way and its other pinholes only, and
// keeps no other reply from waiting.
func TestAReplyDoesNotWaitForAPinholeThatMadeRoom(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		for i := 0; i < maxTotal; i += 256 {
			k.reply(clientA, 60, func() (d []netip.Addr) {
				for _, rr := range block(i) {
					d = append(d, netip.AddrFrom4(rr.Body.(*dnsmessage.AResource).A))
				}
				return d
			}()...)
		}
		k.o.set(func(o *outpost) { o.delay = 100 * time.Millisecond })
		k.Reply(clientB, answers(t, address(dest1, 60))) // a request is on its way
		k.settle()
		began := time.Now()
		first := k.Reply(clientA, answers(t, address(dest1, 0)))
		k.settle()
		both := k.Reply(clientA, answers(t, address(dest1, 0), address(netip.MustParseAddr("192.0.2.3"), 60)))
		k.settle()
		k.Reply(clientA, answers(t, address(dest2, 60)))
		if <-first; time.Since(began) != 100*time.Millisecond {
			t.Errorf("the reply was held back %v, want the 100ms of the request on its way", time.Since(began))
		}
		if <-both; time.Since(began) != 200*time.Millisecond {
			t.Errorf("the reply with another address was held back %v, want the 200ms until that is open", time.Since(began))
		}
		time.Sleep(time.Second)
		if held := k.reply(clientB, 60, dest2); held != 100*time.Millisecond {
			t.Errorf("another client's reply was held back %v, want 100ms", held)
		}
	})
}

// Addresses of the family that a client did not ask over take no room from those it can connect to.
func TestTheOtherFamilyTakesNoRoom(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		k.reply(clientA, 60, dest1)
		for i := range maxTotal / 256 {
			var d []netip.Addr
			for j := range 256 {
				d = append(d, netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 15: byte(j), 14: byte(i)}))
			}
			k.reply(clientA, 3600, d...)
		}
		k.wantOpen("after many AAAA records", pairA1)
	})
}

// Turning it off at the start is tried again until it worked: an earlier Core's tagging would deny everything. Its failure is not told
// to the user, who may never have turned it on: the platform may have no firewall that takes pinholes.
func TestTurningOffAtTheStartIsTriedAgain(t *testing.T) {
	keeping(t, func(k *kept) {
		k.o.set(func(o *outpost) { o.err = errors.New("refused") })
		k.Protect(nil, false)
		time.Sleep(2 * time.Second)
		k.wantAsked("off", "replace replace")
		time.Sleep(time.Hour)
		if len(k.logs)+len(k.told) != 0 {
			t.Errorf("logged %q and told %q, want nothing", k.logs, k.told)
		}
		k.o.set(func(o *outpost) { o.err = nil })
		k.settle()
		k.o.asked()
		time.Sleep(time.Minute + time.Second)
		k.wantAsked("the firewall works", "replace")
		time.Sleep(time.Hour)
		k.Protect(nil, false)
		k.wantAsked("it is off for sure", "")
	})
}

// Core waits for as long as the Outpost may take, 3 minutes: a long list that Core gave up on would never be read, and no pinhole opened.
func TestALongListIsWaitedFor(t *testing.T) {
	keeping(t, func(k *kept) {
		k.o.set(func(o *outpost) { o.delay = 3 * time.Minute })
		k.Protect(lan, false)
		time.Sleep(3*time.Minute + time.Second)
		k.wantAsked("the list was read", "list replace")
	})
}

// Turning it off is tried again until it worked: tagged connections without pinholes would all be denied.
func TestTurningOffIsTriedAgain(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		k.reply(clientA, 60, dest1)
		k.o.set(func(o *outpost) { o.err = errors.New("busy") })
		k.Protect(nil, false)
		time.Sleep(time.Minute)
		k.o.set(func(o *outpost) { o.err = nil })
		time.Sleep(time.Minute + time.Second)
		k.wantOpen("off")
		if k.o.interfaces != nil {
			t.Errorf("the interfaces %q are still protected", k.o.interfaces)
		}
	})
}

// What pf or nftables cannot match, or never forwards, is not sent: a client's own address of the other family needs its own pinhole.
func TestPairsThatNoConnectionHasAreNotSent(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		k.settle()
		k.o.asked()
		if held := k.reply(clientA, 60, netip.MustParseAddr("2001:db8::1")); held != 0 {
			t.Errorf("the reply was held back %v", held)
		}
		for _, client := range []netip.Addr{{}, netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")} {
			if held := k.reply(client, 60, dest1, netip.MustParseAddr("2001:db8::1")); held != 0 {
				t.Errorf("the reply to %v was held back %v", client, held)
			}
		}
		time.Sleep(time.Hour)
		k.wantAsked("no pair to send", "")
		k.reply(netip.MustParseAddr("::ffff:10.0.2.3"), 60, dest1)
		k.wantOpen("a mapped client", pairA1)
	})
}

// A pinhole that made room at the limit closes in the firewall too.
func TestAPinholeThatMadeRoomCloses(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		k.reply(clientA, 1, dest1)
		for i := 0; i < maxTotal; i += 256 {
			var d []netip.Addr
			for j := range 256 {
				d = append(d, netip.AddrFrom4([4]byte{198, 18, byte(i / 256), byte(j)}))
			}
			k.reply(clientA, 60, d...)
		}
		k.settle()
		if got := k.o.pairs(); len(got) != maxTotal || slices.Contains(got, pairA1) {
			t.Errorf("%d pinholes are open, the first one among them: %v; want %d without it", len(got), slices.Contains(got, pairA1), maxTotal)
		}
	})
}

// A lookup over IPv4 opens the IPv6 address for the device's IPv6 address, and the reply waits for that.
func TestALookupOpensForTheWholeDevice(t *testing.T) {
	keeping(t, func(k *kept) {
		k.macs = map[netip.Addr]string{clientA: phone, phoneV6: phone, clientB: laptop}
		k.Protect(lan, false)
		k.settle()
		k.o.set(func(o *outpost) { o.delay = 40 * time.Millisecond })
		if held := k.reply(clientA, 60, dest6); held != 40*time.Millisecond {
			t.Errorf("the reply was held back %v, want the 40ms that the Outpost took", held)
		}
		k.wantOpen("answered", "2001:db8:1::7>2001:db8:2::1")
	})
}

// A lookup over the link-local address of IPv6 opens for the device's other addresses; no router forwards what comes from that one.
func TestALookupOverALinkLocalAddress(t *testing.T) {
	keeping(t, func(k *kept) {
		local := netip.MustParseAddr("fe80::7")
		k.macs = map[netip.Addr]string{local: phone, clientA: phone, phoneV6: phone}
		k.Protect(lan, false)
		k.reply(local.WithZone("em1"), 60, dest1, dest6)
		k.wantOpen("answered", pairA1, "2001:db8:1::7>2001:db8:2::1")
		if held := k.reply(netip.MustParseAddr("fe80::9"), 60, dest1, dest6); held != 0 {
			t.Errorf("a reply that opens nothing was held back %v", held)
		}
		k.wantOpen("a device that is not known", pairA1, "2001:db8:1::7>2001:db8:2::1")
		// asked before the firewall knows another address of the device
		k.macs = map[netip.Addr]string{local: laptop}
		k.reply(local, 60, netip.MustParseAddr("2001:db8:2::2"))
		k.settle()
		k.macs[phoneTmp] = laptop
		k.Denied(phoneTmp)
		if k.settle(); !slices.Contains(k.o.pairs(), "2001:db8:1::8>2001:db8:2::2") {
			t.Errorf("the first address after the link-local one: the firewall has %q open", k.o.pairs())
		}
	})
}

// The firewall denied a connection of an address that Core did not know yet: it gets what its device has open.
func TestADeniedAddressJoinsItsDevice(t *testing.T) {
	keeping(t, func(k *kept) {
		k.macs = map[netip.Addr]string{clientA: phone}
		k.Denied(clientB) // off
		k.Protect(lan, true)
		k.reply(clientA, 60, dest1)
		k.o.asked()
		k.Denied(clientB)
		k.wantAsked("an address without a device", "")
		k.settle()
		k.macs[clientB] = phone
		k.Denied(netip.AddrFrom16(clientB.As16())) // written as IPv6
		k.wantOpen("its device is known", pairA1, pairB1)
		k.wantAsked("its device is known", "patch")
		k.Denied(clientB)
		k.wantAsked("denied again", "")
		k.reply(clientA, 60, dest6) // looked up before the device's IPv6 address is known
		k.wantOpen("no IPv6 address is known", pairA1, pairB1)
		k.macs[phoneV6] = phone
		k.Denied(phoneV6.WithZone("em1"))
		k.wantOpen("its first IPv6 connection", pairA1, pairB1, "2001:db8:1::7>2001:db8:2::1")
	})
}

// A look at the neighbours that hangs holds nobody else back, and its reply 250 ms at most with the firewall's time in it. The pinholes
// open all the same.
func TestALookAtTheNeighboursThatHangs(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		k.settle()
		look := 200 * time.Millisecond
		k.wait = func(client netip.Addr) {
			if client == clientA {
				time.Sleep(look)
			}
		}
		k.o.set(func(o *outpost) { o.delay = 100 * time.Millisecond })
		began := time.Now()
		slow := k.Reply(clientA, answers(t, address(dest1, 60)))
		if d := time.Since(began); d != 0 {
			t.Errorf("Reply itself took %v, want nothing", d)
		}
		if held := k.reply(clientB, 60, dest1); held != 100*time.Millisecond {
			t.Errorf("another client's reply was held back %v, want the 100ms that the Outpost took", held)
		}
		if <-slow; time.Since(began) != 250*time.Millisecond {
			t.Errorf("the reply was held back %v, want 250ms", time.Since(began))
		}
		if held := k.reply(clientA, 60, dest2); held != 0 {
			t.Errorf("a reply after one that waited in vain was held back %v, want not at all", held)
		}
		time.Sleep(time.Second)
		k.wantOpen("later", pairA1, pairA2, pairB1)
		look = time.Second
		if held := k.reply(clientA, 7200, dest1); held != 250*time.Millisecond {
			t.Errorf("the reply was held back %v, want 250ms", held)
		}
		time.Sleep(time.Second)
		k.o.asked()
		k.reply(clientA, 60, dest1)
		time.Sleep(time.Second)
		k.wantAsked("what is open already", "")
		look = 0
		if held := k.reply(clientB, 60, dest2); held != 100*time.Millisecond { // that the look was slow says nothing of the Outpost
			t.Errorf("the next reply was held back %v, want the 100ms that the Outpost took", held)
		}
		look = time.Second
		k.Reply(clientA, answers(t, address(dest1, 60)))
		k.settle()
		k.Protect(nil, false) // off before the look ends
		time.Sleep(time.Second)
		k.wantOpen("off")
	})
}

// An address that joins its device makes a pinhole of the others last longer; the firewall is told of that too.
func TestAPinholeThatLastsLongerByAnotherAddress(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		k.macs = map[netip.Addr]string{clientA: phone}
		k.reply(clientA, 60, dest1)
		k.reply(clientB, 7200, dest1) // its device is not known
		k.settle()
		k.macs[clientB] = phone
		k.reply(clientB, 60, dest2)
		k.settle()
		k.o.set(func(o *outpost) {
			if left := time.Until(o.open[key{client: clientA, destination: dest1}]); left < 2*time.Hour {
				t.Errorf("the firewall closes it in %v, want as late as the other address's, in over 2 hours", left)
			}
		})
	})
}

// With as many pinholes being opened as Core has room for, the next reply waits for one of them: a flood of lookups is not kept in memory.
func TestAFloodOfRepliesIsBounded(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		k.settle()
		var running, most atomic.Int32
		k.wait = func(netip.Addr) {
			most.Store(max(most.Load(), running.Add(1)))
			time.Sleep(100 * time.Millisecond)
			running.Add(-1)
		}
		for range 3000 {
			k.Reply(clientA, answers(t, address(dest1, 60)))
		}
		time.Sleep(time.Second)
		if most.Load() != 1024 {
			t.Errorf("%d were opened at once, want 1024", most.Load())
		}
		k.wantOpen("after the flood", pairA1)
	})
}

// A reply without an address is sent at once, whatever the look at its client takes.
func TestAReplyWithoutAnAddressDoesNotWait(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		k.wait = func(netip.Addr) { time.Sleep(100 * time.Millisecond) }
		if held := k.reply(clientA, 60); held != 0 {
			t.Errorf("the reply was held back %v, want not at all", held)
		}
	})
}

// The firewall's events do not wait for the look at a denied client.
func TestDeniedNeverWaits(t *testing.T) {
	keeping(t, func(k *kept) {
		k.wait = func(netip.Addr) { time.Sleep(time.Second) }
		began := time.Now()
		for range 1000 {
			k.Denied(clientA)
		}
		if d := time.Since(began); d != 0 {
			t.Errorf("it took %v, want nothing", d)
		}
		time.Sleep(2 * time.Minute) // until the looks of those that were kept are over
	})
}

// Many clients at once, an Outpost that fails now and then, and a clock that runs: the firewall ends up with what the table holds.
func TestConcurrentRepliesReachTheFirewall(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Protect(lan, false)
		k.o.set(func(o *outpost) { o.delay = 5 * time.Millisecond })
		var replies sync.WaitGroup
		var want []string
		for c := range 20 {
			client := netip.AddrFrom4([4]byte{10, 1, 0, byte(c)})
			for d := range 10 {
				want = append(want, fmt.Sprintf("%s>192.0.2.%d", client, d))
			}
			replies.Go(func() {
				for d := range 10 {
					k.reply(client, 60, netip.AddrFrom4([4]byte{192, 0, 2, byte(d)}))
				}
			})
		}
		time.Sleep(12 * time.Millisecond)
		k.o.set(func(o *outpost) { o.err = errors.New("once") })
		time.Sleep(6 * time.Millisecond)
		k.o.set(func(o *outpost) { o.err = nil })
		replies.Wait()
		time.Sleep(2 * time.Second)
		k.wantOpen("after all replies", want...)
		time.Sleep(12 * time.Minute)
		k.wantOpen("after their time")
	})
}

// What is exempt reaches the firewall with every replace, and a change of it alone does too, with the pinholes kept.
func TestWhatIsExemptIsPartOfEveryReplace(t *testing.T) {
	keeping(t, func(k *kept) {
		p := Protection{Interfaces: lan, Internal: []string{"igb1"}, ExemptTo: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
			ExemptFrom: []netip.Prefix{netip.MustParsePrefix("10.0.2.9/32")}, Monitor: []netip.Prefix{netip.MustParsePrefix("10.0.3.0/24")}, Enforce: link.Everyone(),
			Exempt: []link.PinholeExemption{{From: []netip.Prefix{netip.MustParsePrefix("10.0.3.0/24")}, To: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}}}
		is := func(when string) {
			t.Helper()
			if c := k.o.replaced; !slices.Equal(c.Internal, p.Internal) || !slices.Equal(c.ExemptTo, p.ExemptTo) || !slices.Equal(c.ExemptFrom, p.ExemptFrom) ||
				!slices.Equal(c.Monitor, p.Monitor) || !slices.Equal(c.Enforce, p.Enforce) || !reflect.DeepEqual(c.Exempt, p.Exempt) {
				t.Errorf("%s: the firewall exempts %+v; want %+v", when, c, p)
			}
		}
		k.Keeper.Protect(p)
		k.reply(clientA, 60, dest1)
		k.o.asked()
		is("on")
		k.Keeper.Protect(p)
		k.wantAsked("the same again", "")
		for when, change := range map[string]func(){"another client": func() { p.ExemptFrom = nil }, "another destination": func() { p.ExemptTo = p.ExemptTo[:0:0] },
			"another internal interface": func() { p.Internal = []string{"igb2"} }, "fewer in Enforce": func() { p.Enforce = p.Monitor }, "no Monitor": func() { p.Monitor = nil },
			"no exemption of a policy": func() { p.Exempt = nil }} {
			change()
			k.Keeper.Protect(p)
			k.wantAsked(when, "replace")
			is(when)
			k.wantOpen(when, pairA1)
		}
		k.Keeper.Protect(Protection{})
		k.wantAsked("off", "replace")
		if c := k.o.replaced; len(c.Interfaces)+len(c.Internal)+len(c.ExemptTo)+len(c.ExemptFrom)+len(c.Monitor)+len(c.Enforce)+len(c.Exempt) > 0 {
			t.Errorf("off, the firewall is asked for %+v", c)
		}
	})
}

// While it is not known who is exempt, the firewall keeps what it has, and what replies open meanwhile comes with the first replace.
func TestNoReplaceBeforeItIsKnownWhoIsExempt(t *testing.T) {
	keeping(t, func(k *kept) {
		k.Keeper.Protect(Protection{Interfaces: lan, Unsettled: true})
		k.wantAsked("unsettled", "list")
		k.reply(clientA, 60, dest1)
		k.wantAsked("a reply while it is unsettled", "")
		k.Keeper.Protect(Protection{Interfaces: lan})
		k.wantAsked("settled", "replace")
		k.wantOpen("settled", pairA1)
		k.Keeper.Protect(Protection{Interfaces: lan, Unsettled: true})
		k.Keeper.Protect(Protection{})
		k.wantAsked("off", "replace")
	})
}

// A client that is known on an interface that is not protected gets no pinhole, and its reply waits for no firewall; one on an interface that
// Core knows nothing of does.
func TestAClientOnAnUnprotectedInterfaceWaitsForNothing(t *testing.T) {
	keeping(t, func(k *kept) {
		k.macs = map[netip.Addr]string{clientA: phone, clientB: laptop}
		k.on = map[string]string{phone: "igb9", laptop: "ovpns1"}
		k.Keeper.Protect(Protection{Interfaces: lan, Unprotected: []string{"igb8", "igb9"}})
		k.settle()
		k.o.asked()
		k.o.set(func(o *outpost) { o.delay = 100 * time.Millisecond })
		if held := k.reply(clientA, 60, dest1); held != 0 {
			t.Errorf("the reply was held back %v", held)
		}
		k.wantAsked("a client that is not protected", "")
		k.reply(clientB, 60, dest1)
		k.wantOpen("one that may be", pairB1)
	})
}

// Scenario (#5744): the status names the strongest mode that a client has who is not exempt, off without one, and none until the firewall has the rules.
func TestTheStrongestModeIsNamed(t *testing.T) {
	nets := func(all ...string) (out []netip.Prefix) {
		for _, n := range all {
			out = append(out, netip.MustParsePrefix(n))
		}
		return out
	}
	some, all := nets("10.0.0.0/24"), nets("0.0.0.0/1", "128.0.0.0/1", "::/0") // all as Core can send it: not merged
	for _, c := range []struct {
		want string
		p    Protection
	}{
		{"tag", Protection{ExemptFrom: some}}, {"monitor", Protection{Monitor: some}}, {"enforce", Protection{Monitor: some, Enforce: some}},
		{"off", Protection{ExemptFrom: link.Everyone()}}, {"off", Protection{ExemptFrom: all, Enforce: some, Monitor: some}},
		{"enforce", Protection{ExemptFrom: some, Enforce: nets("10.0.0.0/23")}}, {"tag", Protection{ExemptFrom: some, Enforce: some, Monitor: some}},
	} {
		keeping(t, func(k *kept) {
			k.o.set(func(o *outpost) { o.delay = 10 * time.Millisecond })
			c.p.Interfaces = lan
			k.Keeper.Protect(c.p)
			if state, mode, _ := k.State(); state != StatePending || mode != "" {
				t.Errorf("on its way, the state is %q and the mode %q; want pending, and none", state, mode)
			}
			time.Sleep(time.Second)
			k.settle()
			if state, mode, _ := k.State(); state != StateOn || mode != c.want {
				t.Errorf("%+v: the state is %q and the mode %q; want on, and %q", c.p, state, mode, c.want)
			}
		})
	}
}

// Scenario (#5744): clients share what each of them looks up. A lookup by one opens the address to it and to all of them, and the reply waits for
// both; one that does not share opens it to itself alone. One on an interface that is not protected opens it to those who share.
func TestALookupOpensToAllWhoShare(t *testing.T) {
	keeping(t, func(k *kept) {
		kids := link.PinholeShare{ID: "kids", From: []netip.Prefix{netip.MustParsePrefix("10.0.2.3/32"), netip.MustParsePrefix("10.7.0.0/16")}}
		lab := link.PinholeShare{ID: "lab", From: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
		on := Protection{Interfaces: lan, Shared: []link.PinholeShare{kids}, Unprotected: []string{"igb9"}}
		k.Keeper.Protect(on)
		k.settle()
		if !reflect.DeepEqual(k.o.replaced.Shared, on.Shared) {
			t.Errorf("the firewall got the clients that share as %v; want %v", k.o.replaced.Shared, on.Shared)
		}
		k.o.set(func(o *outpost) { o.delay = 40 * time.Millisecond })
		if held := k.reply(clientA, 60, dest1); held != 40*time.Millisecond {
			t.Errorf("the reply was held back %v; want the 40ms that the Outpost took", held)
		}
		k.o.set(func(o *outpost) { o.delay = 0 })
		k.wantOpen("one that shares", pairA1, "kids>192.0.2.1")
		k.reply(clientB, 60, dest2)
		k.wantOpen("one that does not", pairA1, "kids>192.0.2.1", "10.0.2.4>192.0.2.2")
		k.o.asked()
		k.reply(clientA, 60, dest1)
		k.wantAsked("a repeated lookup", "")

		server := netip.MustParseAddr("10.7.0.53")
		k.macs, k.on = map[netip.Addr]string{server: laptop}, map[string]string{laptop: "igb9"}
		k.reply(server, 60, dest2)
		k.wantOpen("one that is not protected", pairA1, "kids>192.0.2.1", "10.0.2.4>192.0.2.2", "kids>192.0.2.2")

		on.Shared = []link.PinholeShare{lab}
		k.Keeper.Protect(on)
		k.wantOpen("others share", pairA1, "10.0.2.4>192.0.2.2")
		k.reply(clientB, 60, dest1)
		k.wantOpen("and look up", pairA1, pairB1, "10.0.2.4>192.0.2.2", "lab>192.0.2.1")

		// a link-local address stands for the others of its device; any other counts for itself, as one of them can have a bypass
		k.on, k.macs = nil, map[netip.Addr]string{clientA: laptop, netip.MustParseAddr("fe80::1"): laptop, netip.MustParseAddr("2001:db8:1::3"): laptop}
		k.reply(netip.MustParseAddr("fe80::1"), 60, dest2)
		k.wantOpen("over a link-local address", pairA1, pairA2, pairB1, "10.0.2.4>192.0.2.2", "lab>192.0.2.1", "lab>192.0.2.2")
		k.reply(netip.MustParseAddr("2001:db8:1::3"), 60, netip.MustParseAddr("192.0.2.3"))
		k.wantOpen("over an address that does not share", pairA1, pairA2, pairB1, "10.0.2.3>192.0.2.3", "10.0.2.4>192.0.2.2", "lab>192.0.2.1", "lab>192.0.2.2")

		// what an address with a bypass looks up is for its device alone, also when the address stands for the others
		on.Bypassed = []netip.Prefix{netip.MustParsePrefix("fe80::1/128"), netip.MustParsePrefix("10.0.2.4/32")}
		k.Keeper.Protect(on)
		k.reply(netip.MustParseAddr("fe80::1"), 60, netip.MustParseAddr("192.0.2.3"), netip.MustParseAddr("192.0.2.4"))
		k.reply(clientB, 60, netip.MustParseAddr("192.0.2.4"))
		k.wantOpen("bypassed", pairA1, pairA2, pairB1, "10.0.2.3>192.0.2.3", "10.0.2.3>192.0.2.4", "10.0.2.4>192.0.2.2", "10.0.2.4>192.0.2.4", "lab>192.0.2.1", "lab>192.0.2.2")

		// the next Core takes over what is shared, once it knows who shares
		k.stop()
		k.settle()
		k.start()
		k.Keeper.Protect(Protection{Interfaces: lan, Unsettled: true})
		k.settle()
		on.Shared = []link.PinholeShare{kids, lab}
		k.Keeper.Protect(on)
		k.wantOpen("after a restart", pairA1, pairA2, pairB1, "10.0.2.3>192.0.2.3", "10.0.2.3>192.0.2.4", "10.0.2.4>192.0.2.2", "10.0.2.4>192.0.2.4", "lab>192.0.2.1", "lab>192.0.2.2")
		time.Sleep(time.Second)
		k.o.asked()
		time.Sleep(10 * time.Minute)
		k.wantAsked("nothing is over yet, as the firewall kept its own time", "")
		time.Sleep(2 * time.Minute)
		k.wantOpen("what is shared expires as the rest does")
	})
}
