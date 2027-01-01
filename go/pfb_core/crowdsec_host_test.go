package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/crowdsec"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// csBackend answers the crowdsec and maintenance projections from values the test changes.
type csBackend struct {
	mu     sync.Mutex
	values map[string]map[string]any
	reads  uint64
}

func (b *csBackend) Read(context.Context) (settings.Stored, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reads++
	stored := settings.Stored{Initialized: true, Revision: b.reads, Projections: map[string]map[string]json.RawMessage{}}
	for id, values := range b.values {
		fields := map[string]json.RawMessage{}
		for name, v := range values {
			fields[name], _ = json.Marshal(v)
		}
		stored.Projections[id] = fields
	}
	return stored, nil
}

func (b *csBackend) Write(context.Context, uint64, map[string]map[string]any, settings.Renamed) (uint64, error) {
	return 0, errors.New("not writable")
}

// fakeBouncer records what the host does with it.
type fakeBouncer struct {
	cfg      crowdsec.Config
	prev     bouncer // what the host handed its start
	done     chan struct{}
	once     sync.Once
	starting atomic.Bool  // no pull has succeeded
	asked    atomic.Int32 // how often the host asked its CheckSPOA
	stops    chan struct{}
	watched  sync.Once
	started  chan<- *fakeBouncer // gets the bouncer at the host's first Done, which comes after the host recorded it as running
}

func (f *fakeBouncer) Stop() {
	f.once.Do(func() { close(f.done) })
	f.stops <- struct{}{}
}
func (f *fakeBouncer) Done() <-chan struct{} {
	f.watched.Do(func() { f.started <- f })
	return f.done
}
func (f *fakeBouncer) CheckSPOA(_ context.Context, ip netip.Addr, _ spoa.Message, listsBan, permitted bool) ([]spoa.Action, bool) {
	f.asked.Add(1)
	return []spoa.Action{spoa.SetTxnVar("crowdsec.remediation", spoa.StringValue(fmt.Sprintf("%s %s %t %t", f.cfg.APIURL, ip, listsBan, permitted)))}, true
}
func (f *fakeBouncer) Status() *crowdsec.Status {
	return &crowdsec.Status{LastError: f.cfg.APIURL}
}

func (f *fakeBouncer) Banned(ip netip.Addr) (crowdsec.Ban, bool) {
	if ban := netip.MustParsePrefix("198.51.100.0/24"); ban.Contains(ip) {
		return crowdsec.Ban{Entry: ban, Origin: "CAPI", Scenario: "ssh-bf"}, true
	}
	return crowdsec.Ban{}, !f.starting.Load()
}

// csHarness is a host over csBackend with a fake bouncer: every start, start failure, stop and flush is an event.
type csHarness struct {
	t        *testing.T
	host     *crowdSecHost
	backend  *csBackend
	store    *settings.Store
	cancel   context.CancelFunc
	events   chan string
	started  chan *fakeBouncer // each bouncer the host runs, once it recorded it as running
	failing  bool
	failWith error    // what a failing start answers; nil: a refused LAPI client
	refusals []string // what the host had the bouncer log as refused
	flushes  []error  // what each flush answers, in turn; flushErr once used up
	flushErr error    // what every flush answers once flushes is used up; nil: it empties the tables
	logs     []string
	mu       sync.Mutex
}

func newCSHarness(t *testing.T, crowdsecValues map[string]any, enabled bool) *csHarness {
	t.Helper()
	return newCSHarnessRetrying(t, crowdsecValues, enabled, time.Millisecond)
}

// newCSHarnessRetrying is newCSHarness with the host's wait before it tries again.
func newCSHarnessRetrying(t *testing.T, crowdsecValues map[string]any, enabled bool, retry time.Duration) *csHarness {
	t.Helper()
	b := &csBackend{values: map[string]map[string]any{"crowdsec": crowdsecValues, "maintenance": {"enabled": enabled}}}
	st, err := settings.Load(b, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &csHarness{t: t, backend: b, store: st, cancel: cancel, events: make(chan string, 16), started: make(chan *fakeBouncer, 16)}
	logf := func(format string, args ...any) {
		h.mu.Lock()
		h.logs = append(h.logs, fmt.Sprintf(format, args...))
		h.mu.Unlock()
	}
	// emit never blocks a worker Core's run ending stops: a start or flush failing again every retry fills events.
	emit := func(e string) {
		select {
		case h.events <- e:
		case <-ctx.Done():
		}
	}
	h.host = &crowdSecHost{settings: st, logf: logf, ctx: ctx, retry: retry, kick: make(chan struct{}, 1),
		stopped: make(chan struct{}), captchaKeyFile: "/db/crowdsec_captcha.key",
		start: func(cfg crowdsec.Config, prev bouncer) (bouncer, error) {
			h.mu.Lock()
			failing := h.failing
			h.mu.Unlock()
			if failing {
				emit("start failed")
				h.mu.Lock()
				err := h.failWith
				h.mu.Unlock()
				if err == nil {
					err = errors.New("LAPI client: refused")
				}
				return nil, err
			}
			if p, ok := prev.(*fakeBouncer); ok {
				select {
				case <-p.done:
				default:
					t.Errorf("a bouncer was started while the one it replaces, %p, still runs", p)
				}
			}
			f := &fakeBouncer{cfg: cfg, prev: prev, done: make(chan struct{}), stops: make(chan struct{}, 1),
				started: h.started}
			emit("start " + cfg.APIURL)
			return f, nil
		},
		refused: func(err error, _ string) {
			h.mu.Lock()
			h.refusals = append(h.refusals, err.Error())
			h.mu.Unlock()
		},
		flush: func() error {
			h.mu.Lock()
			err := h.flushErr
			if len(h.flushes) > 0 {
				err, h.flushes = h.flushes[0], h.flushes[1:]
			}
			h.mu.Unlock()
			if err != nil {
				emit("flush failed")
				return err
			}
			emit("flush")
			return nil
		}}
	h.host.tell()
	go h.host.serve()
	t.Cleanup(func() { cancel(); <-h.host.stopped })
	return h
}

// set changes the stored settings, has the store read them again, and tells the host, as SettingsChanged does.
func (h *csHarness) set(crowdsecValues map[string]any, enabled bool) {
	h.t.Helper()
	h.backend.mu.Lock()
	h.backend.values = map[string]map[string]any{"crowdsec": crowdsecValues, "maintenance": {"enabled": enabled}}
	h.backend.mu.Unlock()
	if _, err := h.store.Reload(context.Background()); err != nil {
		h.t.Fatal(err)
	}
	h.host.tell()
}

func (h *csHarness) next() string {
	h.t.Helper()
	select {
	case e := <-h.events:
		return e
	case <-time.After(time.Minute):
		h.t.Fatal("STUCK/ENVIRONMENT: the host did nothing within a minute")
		return ""
	}
}

// quiet is true when no event comes within a short wait: a positive check that the host did nothing.
func (h *csHarness) quiet() bool {
	select {
	case e := <-h.events:
		h.t.Errorf("unexpected event %q", e)
		return false
	case <-time.After(50 * time.Millisecond):
		return true
	}
}

func bouncerOn(url string) map[string]any {
	return map[string]any{"enabled": true, "lapiUrl": url, "apiKey": "s3cretBouncerKey-1234567890"}
}

// Settings that ask for the bouncer start it with the Config they make: SPOA and AppSec only when SPOA is on.
func TestTheBouncerStartsWithTheConfigItsSettingsMake(t *testing.T) {
	values := bouncerOn("https://lapi.test/")
	values["logLevel"] = "debug"
	values["appsecUrl"] = "http://10.0.0.5:7422"
	h := newCSHarness(t, values, true)
	if e := h.next(); e != "start https://lapi.test/" {
		t.Fatalf("event = %q; want the bouncer started", e)
	}
	b := <-h.started
	want := crowdsec.Config{APIURL: "https://lapi.test/", APIKey: "s3cretBouncerKey-1234567890", LogLevel: "debug"}
	if b.cfg != want {
		t.Fatalf("config = %+v; want %+v (no SPOA or AppSec while SPOA is off)", b.cfg, want)
	}

	values["spoa"] = true
	values["appsecFailureAction"] = "deny"
	h.set(values, true)
	if e := h.next(); e != "start https://lapi.test/" {
		t.Fatalf("event = %q; want the bouncer started again with SPOA", e)
	}
	select {
	case <-b.stops:
	default:
		t.Fatal("the bouncer was started again without the first being stopped")
	}
	b2 := <-h.started
	want.SPOA, want.AppSecURL, want.AppSecTimeout, want.AppSecFailureAction = true, "http://10.0.0.5:7422", "500ms", "deny"
	if b2.cfg != want {
		t.Fatalf("config = %+v; want %+v", b2.cfg, want)
	}
}

// Settings read again unchanged leave the running bouncer alone.
func TestUnchangedSettingsLeaveTheBouncerRunning(t *testing.T) {
	h := newCSHarness(t, bouncerOn("https://lapi.test/"), true)
	h.next()
	b := <-h.started
	h.set(bouncerOn("https://lapi.test/"), true)
	if h.quiet() {
		select {
		case <-b.stops:
			t.Fatal("an unchanged read stopped the bouncer")
		default:
		}
	}
}

// Turning the bouncer off stops it and empties its tables, once; Core's run ending stops it and keeps them.
func TestOffStopsAndFlushesButCoreStoppingOnlyStops(t *testing.T) {
	for _, tc := range []struct {
		name    string
		off     map[string]any
		enabled bool
	}{
		{"bouncer off", map[string]any{"enabled": false, "lapiUrl": "https://lapi.test/", "apiKey": "k"}, true},
		{"no key on this node", map[string]any{"enabled": true, "lapiUrl": "https://lapi.test/"}, true},
		{"pfBlockerNG off", bouncerOn("https://lapi.test/"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCSHarness(t, bouncerOn("https://lapi.test/"), true)
			h.next()
			b := <-h.started
			h.set(tc.off, tc.enabled)
			if e := h.next(); e != "flush" {
				t.Fatalf("event = %q; want the tables emptied", e)
			}
			<-b.stops
			h.set(tc.off, tc.enabled)
			h.quiet()
		})
	}

	h := newCSHarness(t, bouncerOn("https://lapi.test/"), true)
	h.next()
	b := <-h.started
	h.cancel()
	<-h.host.stopped
	<-b.stops
	h.quiet()
}

// A bouncer turned on again fills the tables again, so the next off empties them again; until then nobody knows what they hold.
func TestEachOffEmptiesTheTables(t *testing.T) {
	h := newCSHarness(t, bouncerOn("https://lapi.test/"), true)
	h.next()
	for range 2 {
		<-h.started
		h.set(map[string]any{}, true)
		if e := h.next(); e != "flush" {
			t.Fatalf("event = %q; want the tables emptied", e)
		}
		h.set(bouncerOn("https://lapi.test/"), true)
		h.next()
	}
}

// A Core that starts with the bouncer off empties the tables once: it may have been down when the bouncer was turned off.
func TestACoreStartingWithTheBouncerOffEmptiesTheTablesOnce(t *testing.T) {
	h := newCSHarness(t, map[string]any{}, true)
	if e := h.next(); e != "flush" {
		t.Fatalf("event = %q; want the tables emptied", e)
	}
	h.set(map[string]any{}, true)
	h.quiet()
}

// A bouncer that cannot start is tried again, and one that stops on its own (a panic) is started again.
func TestTheBouncerIsStartedAgainAfterAFailedStartAndAfterItStopped(t *testing.T) {
	h := newCSHarness(t, map[string]any{}, true)
	h.next() // flush
	h.mu.Lock()
	h.failing = true
	h.mu.Unlock()
	h.set(bouncerOn("https://lapi.test/"), true)
	for range 3 {
		if e := h.next(); e != "start failed" {
			t.Fatalf("event = %q; want the failed start, tried again", e)
		}
	}
	h.mu.Lock()
	h.failing = false
	logged := slices.Clone(h.logs)
	h.mu.Unlock()
	if len(logged) != 1 || !strings.Contains(logged[0], "could not start") {
		t.Fatalf("logged %q; want the repeating failure once", logged)
	}
	for e := h.next(); e != "start https://lapi.test/"; e = h.next() {
		if e != "start failed" {
			t.Fatalf("event = %q; want the start tried again", e)
		}
	}
	b := <-h.started
	b.once.Do(func() { close(b.done) }) // the bouncer's goroutine ended on its own
	if e := h.next(); e != "start https://lapi.test/" {
		t.Fatalf("event = %q; want the bouncer started again", e)
	}
}

// CrowdSecStatus answers the running bouncer's status, or that none runs. FilterReloaded is not the bouncer's: a filter reload leaves
// its tables on the supported pfSense versions, and each pull's reconcile repairs a table that went missing (#4332).
func TestCrowdSecStatusReachesTheRunningBouncerAndFilterReloadedIsNotTheBouncers(t *testing.T) {
	h := newCSHarness(t, bouncerOn("https://lapi.test/"), true)
	methods := map[string]method{"SettingsChanged": {call: func(context.Context, []byte) (any, error) { return struct{}{}, nil }}}
	h.host.wrap(methods)
	if _, ok := methods["FilterReloaded"]; ok {
		t.Fatal("the CrowdSec host serves FilterReloaded; want it left to the platform's facts")
	}
	status := func() string {
		res, err := methods["CrowdSecStatus"].call(context.Background(), []byte(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(res)
		return string(raw)
	}
	h.next()
	b := <-h.started
	if got := status(); got != fmt.Sprintf(`{"running":true,"status":%s}`, mustJSON(t, b.Status())) {
		t.Fatalf("CrowdSecStatus = %s; want the running bouncer's status", got)
	}

	if _, err := methods["SettingsChanged"].call(context.Background(), []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	h.set(map[string]any{}, true)
	h.next() // flush
	if got := status(); got != `{"running":false,"status":null}` {
		t.Fatalf("CrowdSecStatus = %s; want none running", got)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Core's SPOA listener asks the running bouncer (#4303 slice D): nothing while none runs, the running one's answer while it does.
func TestTheSPOAListenerAsksTheRunningBouncer(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.9")
	h := newCSHarness(t, bouncerOn("https://lapi.test/"), false)
	if e := h.next(); e != "flush" {
		t.Fatalf("event = %q; want the tables emptied while the bouncer is off", e)
	}
	if acts, blocked := h.host.checkSPOA(context.Background(), ip, spoa.Message{}, true, false); acts != nil || blocked {
		t.Fatalf("no bouncer: checkSPOA = (%+v, %v); want nothing", acts, blocked)
	}

	h.set(bouncerOn("https://lapi.test/"), true)
	if e := h.next(); e != "start https://lapi.test/" {
		t.Fatalf("event = %q; want the bouncer started", e)
	}
	<-h.started
	acts, blocked := h.host.checkSPOA(context.Background(), ip, spoa.Message{}, false, true)
	if want := "https://lapi.test/ 203.0.113.9 false true"; !blocked || len(acts) != 1 || acts[0].Value.String != want {
		t.Fatalf("running: checkSPOA = (%+v, %v); want the bouncer's answer %q", acts, blocked, want)
	}
}

// GIVEN Core whose CrowdSec worker is emptying the tables, which the Outpost holds up
// WHEN the API cannot listen, or its server fails, while Core's own context goes on
// THEN run waits for the worker, and returns 1 once the Outpost answered (#5104).
func TestRunWaitsForTheCrowdSecWorkerWhenTheAPIFails(t *testing.T) {
	for name, tc := range map[string]struct {
		serves bool // the API listens, and its server fails later
		log    string
	}{
		"the API cannot listen": {false, "cannot listen on"},
		"the server fails":      {true, "stopped serving"},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.serves && runtime.GOOS != "linux" {
				t.Skip("breakListener needs Linux epoll")
			}
			dir := scratchDir(t)
			socket := filepath.Join(dir, "run", "api.sock")
			if !tc.serves { // a file where the socket's directory goes
				if err := os.WriteFile(filepath.Dir(socket), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			asked, answer := make(chan struct{}), make(chan struct{})
			ask, release := sync.OnceFunc(func() { close(asked) }), sync.OnceFunc(func() { close(answer) })
			jobs := linktest.Outpost(t, func(_ link.Job, ctrl *net.UnixConn, _ []*os.File) link.Outcome {
				ask()
				<-answer
				_ = link.WriteTables(ctrl, link.TablesAnswer{})
				return link.Outcome{}
			}, func(string) (link.Bound, []*os.File) {
				<-asked // Core's start waits for this answer, so the API fails only once the worker is at its tables
				return link.Bound{}, nil
			})
			fd, err := syscall.Dup(int(jobs.Fd())) // Core's own, which it closes
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			code := make(chan int, 1)
			done := make(chan struct{})
			var stderr syncBuffer
			go func() {
				defer close(done)
				code <- run(ctx, []string{"--socket", socket, "--state-dir", filepath.Join(dir, "state"), "--jobs-fd", strconv.Itoa(fd)}, &stderr)
			}()
			t.Cleanup(func() {
				ask()
				release()
				cancel()
				select {
				case <-done:
				case <-time.After(watchdog):
					t.Errorf("STUCK/ENVIRONMENT: run did not return; stderr %s", stderr.String())
				}
			})
			if tc.serves {
				within(t, "Core to serve its API", func() bool { return strings.Contains(stderr.String(), "serving API") })
				breakListener(t, socket)
			}
			within(t, "run returning, or waiting in crowdSecHost.stop,", func() bool {
				stacks := make([]byte, 1<<20)
				return len(code) == 1 || strings.Contains(string(stacks[:runtime.Stack(stacks, true)]), "(*crowdSecHost).stop(")
			})
			if len(code) == 1 {
				t.Errorf("run returned while its CrowdSec worker was still emptying the tables; stderr %s", stderr.String())
			}
			release()
			if got := exitCode(t, code); got != 1 || !strings.Contains(stderr.String(), tc.log) {
				t.Errorf("run = %d, stderr %s; want 1 and %q", got, stderr.String(), tc.log)
			}
		})
	}
}
