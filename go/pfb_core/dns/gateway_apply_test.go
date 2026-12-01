package dns

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
)

// Durations the tests' gateway asks its timer for, each its own: the timer seam tells them apart by them.
const (
	testReadyTimeout = time.Hour
	testCloseBudget  = 7 * time.Second
	testRetryDelay   = 11 * time.Second
)

// applyRig is a Gateway with a controlled decider boot and controlled timers: every event is recorded in order.
type applyRig struct {
	t      *testing.T
	g      *Gateway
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
	s := seams{readyTimeout: testReadyTimeout, closeBudget: testCloseBudget, retryDelay: testRetryDelay}
	s.bootTimer = func(d time.Duration) (<-chan time.Time, func() bool) {
		r.record("timer " + d.String())
		return r.fires[d], func() bool { return true } // nil for the boot's own deadline: it never fires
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
	paths := Paths{UnboundConf: filepath.Join(dir, "absent"), TLSPEM: filepath.Join(dir, "tls.pem"), LogDir: dir}
	r.g = newGatewayWith(paths, func() decider.Options { r.record("source"); return decider.Options{} },
		func(decider.Options) { r.record("booted") }, nil, nil, r.logs.logf, s)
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
	r.fail = 2 // the boot with the DNSBL, and the one without it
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

// fakeResolver records the takeover's calls to Unbound.
type fakeResolver struct{ rig *applyRig }

func (f fakeResolver) StopUnbound(context.Context) error  { f.rig.record("stop unbound"); return nil }
func (f fakeResolver) StartUnbound(context.Context) error { f.rig.record("start unbound"); return nil }

// Scenario (#4298): Standalone stops Unbound once the decider booted and before it binds, and starts it again when it stops serving.
func TestStandaloneTakesUnboundOverAfterTheBootAndGivesItBackAtTheStop(t *testing.T) {
	r := newApplyRig(t)
	r.g.resolver = fakeResolver{r}
	r.g.seams.trace = func(step string) { r.record(step) }
	r.g.Apply(&Config{Listen: []string{"127.0.0.1"}})
	within(t, "booted", func() bool { return slices.Contains(r.seen(), "booted") })
	got := strings.Join(r.seen(), ",")
	if !strings.Contains(got, "open,stop unbound,bind,ready") {
		t.Errorf("events %s: want the open, then Unbound stopped, then the bind", got)
	}

	r.g.Apply(nil)
	within(t, "Unbound started again", func() bool { return slices.Contains(r.seen(), "start unbound") })
	if r.g.Serving() {
		t.Error("serving after pfB-DNS was turned off")
	}
}

// gatedResolver is fakeResolver whose StopUnbound waits for release.
type gatedResolver struct {
	fakeResolver
	stopping chan struct{}
	release  chan struct{}
}

func (f gatedResolver) StopUnbound(ctx context.Context) error {
	err := f.fakeResolver.StopUnbound(ctx)
	f.stopping <- struct{}{}
	<-f.release
	return err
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
			gated := gatedResolver{fakeResolver{r}, make(chan struct{}), make(chan struct{})}
			r.g.resolver = gated
			r.g.Apply(&Config{Listen: []string{"127.0.0.1"}})
			<-gated.stopping

			// When a newer state comes while the takeover stops Unbound
			r.g.Apply(c.next)
			close(gated.release)

			// Then the overtaken start closes its decider and Unbound is started again
			within(t, "the overtaken start's decider closed", func() bool { return slices.Contains(r.seen(), "closed") })
			within(t, "Unbound started again", func() bool { return slices.Contains(r.seen(), "start unbound") })
			events := r.seen()
			if slices.Index(events, "start unbound") < slices.Index(events, "closed") {
				t.Errorf("events %v: want Unbound started again after the overtaken start closed", events)
			}
		})
	}
}

// Scenario (#4303 review): a Standalone gateway restarted for a Standalone Config gives Unbound back while the next decider boots,
// and stops it again once that decider booted: DNS is answered during the boot.
func TestAStandaloneRestartGivesUnboundBackWhileTheNextDeciderBoots(t *testing.T) {
	r := newApplyRig(t)
	r.g.resolver = fakeResolver{r}
	r.g.Apply(&Config{Listen: []string{"127.0.0.1"}})
	within(t, "booted", func() bool { return slices.Contains(r.seen(), "booted") })

	// When the listeners change
	r.g.Apply(&Config{Listen: []string{"127.0.0.1", "127.0.0.2"}})

	// Then Unbound is started again before the next decider's open and stopped again after it
	within(t, "the second boot", func() bool { return strings.Count(strings.Join(r.seen(), ","), "booted") == 2 })
	steps := slices.DeleteFunc(r.seen(), func(e string) bool {
		return !slices.Contains([]string{"open", "stop unbound", "closed", "start unbound"}, e)
	})
	if got := strings.Join(steps, ","); got != "open,stop unbound,closed,start unbound,open,stop unbound" {
		t.Errorf("events %v: want the old decider closed, Unbound started, then the next open and Unbound stopped again", r.seen())
	}
}
