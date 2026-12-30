package dns

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/local"
)

// Durations the tests' gateway asks its timer for, each its own: the timer seam tells them apart by them.
const (
	testCloseBudget = 7 * time.Second
	testRetryDelay  = 11 * time.Second
)

// applyRig is a Gateway with a controlled decider boot and controlled timers: every event is recorded in order.
type applyRig struct {
	t      *testing.T
	g      *Gateway
	binder *heldBinder
	logs   *capture
	mu     sync.Mutex
	events []string
	opens  chan chan struct{} // each boot's open sends a gate here when the test holds boots
	fires  map[time.Duration]chan time.Time
	hold   bool // boots wait on their gate
	fail   int  // this many next opens fail
	closes func() (release <-chan struct{})
}

func (r *applyRig) record(e string) {
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
}

func (r *applyRig) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.events)
}

// gatedCloseFrontend records its Close, which returns once release closes (nil: at once).
type gatedCloseFrontend struct {
	echoFrontend
	rig     *applyRig
	release <-chan struct{}
}

func (f gatedCloseFrontend) Close() {
	if f.release != nil {
		<-f.release
	}
	f.rig.record("closed")
}

func newApplyRig(t *testing.T) *applyRig {
	t.Helper()
	r := &applyRig{t: t, logs: &capture{}, opens: make(chan chan struct{}, 8), fires: map[time.Duration]chan time.Time{}}
	for _, d := range []time.Duration{testCloseBudget, testRetryDelay} {
		r.fires[d] = make(chan time.Time, 1)
	}
	s := seams{closeBudget: testCloseBudget, retryDelay: testRetryDelay}
	s.timer = func(d time.Duration) (<-chan time.Time, func() bool) {
		r.record("timer " + d.String())
		return r.fires[d], func() bool { return true }
	}
	s.open = func(opts decider.Options) (frontend, error) {
		r.record("open")
		r.mu.Lock()
		hold, fail := r.hold, r.fail > 0
		if fail {
			r.fail--
		}
		r.mu.Unlock()
		if hold {
			gate := make(chan struct{})
			r.opens <- gate
			<-gate
		}
		if fail {
			return nil, errors.New("no snapshot")
		}
		var release <-chan struct{}
		if r.closes != nil {
			release = r.closes()
		}
		return gatedCloseFrontend{rig: r, release: release}, nil
	}
	dir := t.TempDir()
	paths := Paths{LogDir: dir}
	r.binder = &heldBinder{wants: func() []dnslisten.Want { return []dnslisten.Want{{Kind: "udp+tcp", Host: "127.0.0.1"}} }, record: r.record}
	r.g = newGatewayWith(paths, func() decider.Options { r.record("source"); return decider.Options{} }, coretest.Settings,
		func(decider.Options) { r.record("booted") }, r.binder, nil, r.logs.logf, s)
	t.Cleanup(func() {
		r.mu.Lock()
		r.hold = false
		r.mu.Unlock()
		for {
			select {
			case gate := <-r.opens:
				close(gate)
				continue
			default:
			}
			break
		}
		r.g.Stop()
	})
	return r
}

func testConfig(upstream string) *Config {
	return &Config{Listen: []string{"127.0.0.1"}, Unbound: upstream}
}

// within waits for cond, failing as STUCK after the watchdog.
func within(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(watchdog)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("STUCK/ENVIRONMENT: %s did not happen within the %s watchdog", what, watchdog)
		}
		time.Sleep(time.Millisecond)
	}
}

func (r *applyRig) logged(text string) func() bool {
	return func() bool { return strings.Contains(r.logs.text(), text) }
}

// Scenario: a newer Config ends a boot still running and is served; the boot it ended is never reported as served.
func TestANewerConfigEndsABootStillRunningAndIsServedInstead(t *testing.T) {
	r := newApplyRig(t)
	r.hold = true
	r.g.Apply(testConfig("127.0.0.1:5301"))
	held := <-r.opens // the first boot waits in its decider's open

	// When a newer Config comes while it boots
	r.mu.Lock()
	r.hold = false
	r.mu.Unlock()
	r.g.Apply(testConfig("127.0.0.1:5302"))

	// Then the newer one serves, without the first boot ever finishing
	within(t, "the newer Config's ready line", r.logged("ready upstream 127.0.0.1:5302"))
	if strings.Contains(r.logs.text(), "ready upstream 127.0.0.1:5301") {
		t.Errorf("the ended boot served: %s", r.logs.text())
	}
	if got := slices.Index(r.seen(), "booted"); got < 0 || slices.Index(r.seen()[got+1:], "booted") >= 0 {
		t.Errorf("events %v: want exactly one booted, for the newer Config", r.seen())
	}
	close(held)
}

// Scenario (#4303 round 2, finding 2): a stop never waits behind a boot, however long the decider takes to load.
func TestAStopDuringABootReturnsWithoutWaitingForIt(t *testing.T) {
	r := newApplyRig(t)
	r.hold = true
	r.g.Apply(testConfig("127.0.0.1:5303"))
	held := <-r.opens
	defer close(held)

	stopped := make(chan struct{})
	go func() { r.g.Stop(); close(stopped) }()

	select {
	case <-stopped:
	case <-time.After(watchdog):
		t.Fatalf("STUCK: Stop waited for the boot held in its decider's open; events %v", r.seen())
	}
	if r.g.Serving() {
		t.Error("the gateway serves after Stop")
	}
}

// Scenario (#4303 round 2, findings 3 and 5): a restart boots the next decider only once the old one closed, and waits for that
// Close only for its budget.
func TestARestartBootsTheNextDeciderOnceTheOldOneClosedOrItsBudgetRanOut(t *testing.T) {
	for _, c := range []struct {
		name  string
		end   func(r *applyRig, release chan struct{})
		first string // what comes before the second open
	}{
		{"closed", func(_ *applyRig, release chan struct{}) { close(release) }, "closed"},
		{"budget", func(r *applyRig, _ chan struct{}) { r.record("budget"); r.fires[testCloseBudget] <- time.Time{} }, "budget"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newApplyRig(t)
			release := make(chan struct{})
			first := true
			r.closes = func() <-chan struct{} {
				if first {
					first = false
					return release
				}
				return nil
			}
			r.g.Apply(testConfig("127.0.0.1:5304"))
			within(t, "the first ready line", r.logged("ready upstream 127.0.0.1:5304"))

			// When the listeners change: the gateway restarts, and waits for the old decider's Close
			r.g.Apply(&Config{Listen: []string{"127.0.0.1", "127.0.0.2"}, Unbound: "127.0.0.1:5304"})
			within(t, "the wait for the old decider's Close", func() bool { return slices.Contains(r.seen(), "timer "+testCloseBudget.String()) })
			if n := strings.Count(strings.Join(r.seen(), ","), "open"); n != 1 {
				t.Fatalf("before the old decider closed or its budget ran out, events %v: want no second open", r.seen())
			}
			c.end(r, release)

			within(t, "the second ready line", func() bool { return strings.Count(r.logs.text(), "ready upstream") == 2 })
			events := r.seen()
			second := slices.Index(events, "timer "+testCloseBudget.String())
			if i := slices.Index(events[second:], c.first); i < 0 || i > slices.Index(events[second:], "open") {
				t.Errorf("events %v: want %s before the second open", events, c.first)
			}
			if c.name == "budget" {
				close(release)
			}
		})
	}
}

// Scenario (#4303 round 2, finding 6): a start that failed is tried again while its Config is still the one asked for.
func TestAFailedStartIsTriedAgainAfterTheRetryDelay(t *testing.T) {
	r := newApplyRig(t)
	r.fail = 1
	r.g.Apply(testConfig("127.0.0.1:5305"))
	within(t, "the retry timer", func() bool { return slices.Contains(r.seen(), "timer "+testRetryDelay.String()) })
	if r.g.Serving() {
		t.Fatal("a start whose decider did not boot serves")
	}

	r.fires[testRetryDelay] <- time.Time{}

	within(t, "the retried start's ready line", r.logged("ready upstream 127.0.0.1:5305"))
	if !r.g.Serving() {
		t.Error("the retried start does not serve")
	}
}

// Scenario (#4986): the Outpost keeps what an Up bound until a Down, also for a start that fails after it, so the gateway says Down then.
func TestAStartThatFailsAfterItsUpSaysDown(t *testing.T) {
	r := newApplyRig(t)
	r.binder.wants = func() []dnslisten.Want { return nil } // no socket to serve
	r.g.Apply(testConfig("127.0.0.1:5307"))
	within(t, "the retry timer", func() bool { return slices.Contains(r.seen(), "timer "+testRetryDelay.String()) })
	got := r.seen()
	if up, down := slices.Index(got, "up"), slices.Index(got, "down"); up < 0 || down < up || down > slices.Index(got, "timer "+testRetryDelay.String()) {
		t.Errorf("events %v: want down after up, before the wait for the next start", got)
	}
}

// Scenario (#4303 round 2, finding 7): what a boot read is reported only once it serves; a Config that only changes the forwarding
// is served in place, with no second boot.
func TestAForwardingChangeIsServedInPlaceWithoutABoot(t *testing.T) {
	r := newApplyRig(t)
	c := testConfig("127.0.0.1:5306")
	r.g.Apply(c)
	within(t, "booted", func() bool { return slices.Contains(r.seen(), "booted") })
	if got := r.seen(); slices.Index(got, "source") > slices.Index(got, "open") || slices.Index(got, "booted") < slices.Index(got, "open") {
		t.Errorf("events %v: want source, then open, then booted", got)
	}

	next := *c
	next.Forward = forward.Config{Unbound: true, CacheSize: 10, CacheMax: time.Minute}
	r.g.Apply(&next)
	within(t, "the forwarder in place", func() bool {
		r.g.mu.Lock()
		defer r.g.mu.Unlock()
		return r.g.served == &next && r.g.srv.g.router.Load() != nil
	})
	if n := strings.Count(strings.Join(r.seen(), ","), "open"); n != 1 {
		t.Errorf("events %v: a forwarding change booted the decider again", r.seen())
	}
}

// Scenario (#4298): Standalone stops Unbound once the decider booted and before it binds, and starts it again when it stops serving.
func TestStandaloneTakesUnboundOverAfterTheBootAndGivesItBackAtTheStop(t *testing.T) {
	r := newApplyRig(t)
	r.g.seams.trace = func(step string) { r.record(step) }
	r.g.Apply(&Config{Listen: []string{"127.0.0.1"}})
	within(t, "booted", func() bool { return slices.Contains(r.seen(), "booted") })
	// the boot's deadline is armed beside the open, in either order, so its timer is left out
	got := strings.Join(slices.DeleteFunc(r.seen(), func(e string) bool { return strings.HasPrefix(e, "timer ") }), ",")
	if !strings.Contains(got, "open,up,bind,ready") {
		t.Errorf("events %s: want the open, then the Binder told the gateway serves (it stops Unbound), then the bind", got)
	}

	r.g.Apply(nil)
	within(t, "Unbound started again", func() bool { return slices.Contains(r.seen(), "down") })
	if r.g.Serving() {
		t.Error("serving after pfB-DNS was turned off")
	}
}

// Scenario (#4303 review): a Standalone start overtaken while it stops Unbound gives Unbound back once it ended that start: the
// newer state (off, or Unbound mode) does not serve DNS without it.
func TestAStandaloneStartOvertakenDuringItsTakeoverGivesUnboundBack(t *testing.T) {
	for _, c := range []struct {
		name string
		next *Config
	}{{"off", nil}, {"unbound mode", testConfig("127.0.0.1:5307")}} {
		t.Run(c.name, func(t *testing.T) {
			r := newApplyRig(t)
			stopping, release := make(chan struct{}), make(chan struct{})
			var once sync.Once // the first Up only: the takeover in progress
			r.binder.gate = func() { once.Do(func() { stopping <- struct{}{}; <-release }) }
			r.g.Apply(&Config{Listen: []string{"127.0.0.1"}})
			<-stopping

			// When a newer state comes while the takeover stops Unbound
			r.g.Apply(c.next)
			close(release)

			// Then the overtaken start closes its decider and Unbound is started again
			within(t, "the overtaken start's decider closed", func() bool { return slices.Contains(r.seen(), "closed") })
			within(t, "Unbound started again", func() bool { return slices.Contains(r.seen(), "down") })
			events := r.seen()
			if slices.Index(events, "down") < slices.Index(events, "closed") {
				t.Errorf("events %v: want Unbound started again after the overtaken start closed", events)
			}
		})
	}
}

// Scenario (#4303 review): a Standalone gateway restarted for a Standalone Config gives Unbound back while the next decider boots,
// and stops it again once that decider booted: DNS is answered during the boot.
func TestAStandaloneRestartGivesUnboundBackWhileTheNextDeciderBoots(t *testing.T) {
	r := newApplyRig(t)
	r.g.Apply(&Config{Listen: []string{"127.0.0.1"}})
	within(t, "booted", func() bool { return slices.Contains(r.seen(), "booted") })

	// When the listeners change
	r.g.Apply(&Config{Listen: []string{"127.0.0.1", "127.0.0.2"}})

	// Then Unbound is started again before the next decider's open and stopped again after it
	within(t, "the second boot", func() bool { return strings.Count(strings.Join(r.seen(), ","), "booted") == 2 })
	steps := slices.DeleteFunc(r.seen(), func(e string) bool {
		return !slices.Contains([]string{"open", "up", "closed", "down"}, e)
	})
	if got := strings.Join(steps, ","); got != "open,up,closed,down,open,up" {
		t.Errorf("events %v: want the old decider closed, Unbound started, then the next open and Unbound stopped again", r.seen())
	}
}

// Scenario (#6561): given local records that came while the decider booted, when the server then serves, then it answers by them from
// its first query, and by later ones from then on. The start logs a listener once it serves and before it is over: the test asks at
// that line.
func TestAServerAnswersByTheLocalRecordsFromItsFirstQuery(t *testing.T) {
	const listening = "listening udp+tcp "
	records := func(address string) *local.Table {
		return local.New([]local.Record{{Name: "nas.example", Addrs: []netip.Addr{netip.MustParseAddr(address)}}})
	}
	r := newApplyRig(t)
	r.g.SetACL(aclRows(t, "access-control: 127.0.0.1/32 allow"))
	var listener string
	query := buildQuery(t, 7, "nas.example.", true)
	ask := func() string { // the first one runs in the gateway's goroutine, which must not end the test
		c, err := net.Dial("udp", listener)
		if err != nil {
			return err.Error()
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(watchdog))
		if _, err := c.Write(query); err != nil {
			return err.Error()
		}
		buf := make([]byte, 512)
		n, err := c.Read(buf)
		if err != nil {
			return err.Error()
		}
		var reply dnsmessage.Message
		if err := reply.Unpack(buf[:n]); err != nil {
			return err.Error()
		}
		if len(reply.Answers) != 1 {
			return fmt.Sprintf("%d answer records", len(reply.Answers))
		}
		a, _ := reply.Answers[0].Body.(*dnsmessage.AResource)
		if a == nil {
			return "no A record"
		}
		return netip.AddrFrom4(a.A).String()
	}
	first := make(chan string, 1)
	r.g.logf = func(format string, args ...any) {
		if line := fmt.Sprintf(format, args...); strings.HasPrefix(line, listening) {
			listener = strings.TrimPrefix(line, listening)
			first <- ask()
			r.g.SetLocal(records("192.0.2.78"))
		}
		r.logs.logf(format, args...)
	}

	r.hold = true
	r.g.Apply(testConfig("127.0.0.1:5308"))
	booting := <-r.opens
	r.g.SetLocal(records("192.0.2.77"))
	close(booting)

	if got := <-first; got != "192.0.2.77" {
		t.Errorf("the first query for nas.example: %s, want the local record's 192.0.2.77", got)
	}
	within(t, "the end of the start", func() bool { return slices.Contains(r.seen(), "booted") })
	if got := ask(); got != "192.0.2.78" {
		t.Errorf("after the records changed during the start, nas.example: %s, want 192.0.2.78", got)
	}
}
