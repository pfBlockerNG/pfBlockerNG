package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/crowdsec"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// spoaBouncerOn is bouncerOn with the SPOA on.
func spoaBouncerOn(url string) map[string]any {
	values := bouncerOn(url)
	values["spoa"] = true
	return values
}

// failStarts has every start from now on fail with err (nil: an error that Core tries again), or succeed.
func (h *csHarness) failStarts(failing bool, err error) {
	h.mu.Lock()
	h.failing, h.failWith = failing, err
	h.mu.Unlock()
}

// answers is whether the SPOA listener gets a CrowdSec answer.
func (h *csHarness) answers() bool {
	acts, _ := h.host.checkSPOA(context.Background(), netip.MustParseAddr("203.0.113.9"), spoa.Message{}, false)
	return len(acts) > 0
}

// answersWhileStartsFail checks that last answers the SPOA in three failing starts and the waits between them, while Core reports no
// bouncer running; then that the bouncer a start at last makes answers in its place. It returns that bouncer.
func (h *csHarness) answersWhileStartsFail(last *fakeBouncer) *fakeBouncer {
	h.t.Helper()
	for range 3 {
		if e := h.next(); e != "start failed" {
			h.t.Fatalf("event = %q; want the failed start", e)
		}
		if before := last.asked.Load(); !h.answers() || last.asked.Load() != before+1 {
			h.t.Fatal("the last bouncer does not answer the SPOA while the starts fail")
		}
		if st := h.host.status(); st != nil {
			h.t.Fatalf("status = %s while no bouncer runs; want none", mustJSON(h.t, st))
		}
	}
	h.failStarts(false, nil)
	for e := h.next(); e != "start https://lapi.test/"; e = h.next() {
		if e != "start failed" {
			h.t.Fatalf("event = %q; want the start tried again", e)
		}
	}
	next := <-h.started
	asked := last.asked.Load()
	if !h.answers() || next.asked.Load() != 1 || last.asked.Load() != asked {
		h.t.Fatalf("after the start the new bouncer was asked %d times and the last %d more; want the new one alone",
			next.asked.Load(), last.asked.Load()-asked)
	}
	return next
}

// While the bouncer is started again on the same LAPI URL and key, after a settings change or a panic, the SPOA answers from the last
// bouncer: HAProxy must not let in the clients it blocks for as long as the starts fail (#4805).
func TestTheLastBouncerAnswersTheSPOAWhileTheNextIsStarted(t *testing.T) {
	values := spoaBouncerOn("https://lapi.test/")
	h := newCSHarness(t, values, true)
	h.next()
	first := <-h.started

	h.failStarts(true, nil)
	values["logLevel"] = "debug"
	h.set(values, true)
	second := h.answersWhileStartsFail(first)

	h.failStarts(true, nil)
	second.once.Do(func() { close(second.done) }) // a panic
	h.answersWhileStartsFail(second)
}

// The last bouncer answers no more once its decisions are not what the settings ask for: another LAPI URL or key, the SPOA off, or the
// bouncer off or refused, which empties the tables (#4805).
func TestTheLastBouncerStopsAnsweringTheSPOA(t *testing.T) {
	with := func(name string, v any) map[string]any {
		values := maps.Clone(spoaBouncerOn("https://lapi.test/"))
		values[name] = v
		return values
	}
	refused := fmt.Errorf("%w: appsec_url", crowdsec.ErrConfig)
	for _, tc := range []struct {
		name    string
		values  map[string]any
		enabled bool
		err     error
		event   string // the last event before the host waits
	}{
		{"LAPI URL", with("lapiUrl", "https://other.test/"), true, nil, "start failed"},
		{"LAPI key", with("apiKey", "an0therBouncerKey-1234567890"), true, nil, "start failed"},
		{"SPOA off", with("spoa", false), true, nil, "start failed"},
		{"bouncer off", with("enabled", false), true, nil, "flush"},
		{"pfBlockerNG off", spoaBouncerOn("https://lapi.test/"), false, nil, "flush"},
		{"settings refused", with("appsecUrl", "ftp://appsec.test/"), true, refused, "flush"},
	} {
		for _, waiting := range []bool{false, true} { // the change comes while the bouncer runs, or while its starts already fail
			t.Run(fmt.Sprintf("%s, starts already failing %t", tc.name, waiting), func(t *testing.T) {
				h := newCSHarness(t, spoaBouncerOn("https://lapi.test/"), true)
				h.next()
				<-h.started
				if !h.answers() {
					t.Fatal("the running bouncer does not answer the SPOA")
				}
				h.failStarts(true, nil)
				if waiting {
					h.set(with("logLevel", "debug"), true)
					if e := h.next(); e != "start failed" || !h.answers() {
						t.Fatalf("event %q, the last bouncer answers %t; want a failed start and its answer", e, h.answers())
					}
				}
				h.failStarts(true, tc.err)
				h.set(tc.values, tc.enabled)
				tries := 0
				// a start of the settings before the change may still fail first
				for e := ""; e != "flush"; {
					if e = h.next(); e == tc.event && !h.answers() {
						return
					}
					if tries++; tries == 20 {
						break
					}
				}
				t.Fatalf("the last bouncer still answers the SPOA after the change (%s)", tc.name)
			})
		}
	}
}

// The listener counts what the last bouncer answers while CrowdSecStatus says none runs (#4805).
func TestTheListenerKeepsCrowdSecsRemediationWhileNoBouncerRuns(t *testing.T) {
	values := spoaBouncerOn("https://lapi.test/")
	h := newCSHarness(t, values, true)
	h.next()
	<-h.started
	h.failStarts(true, nil)
	values["logLevel"] = "debug"
	h.set(values, true)
	if e := h.next(); e != "start failed" {
		t.Fatalf("event = %q; want the failed start", e)
	}

	methods := map[string]method{"SettingsChanged": {}}
	h.host.wrap(methods)
	res, err := methods["CrowdSecStatus"].call(context.Background(), []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(res); string(raw) != `{"running":false,"status":null}` {
		t.Errorf("CrowdSecStatus = %s; want none running", raw)
	}

	e := newSPOAEngine(context.Background(), "", nil, nil)
	e.crowdSec = h.host.checkSPOA
	_, blocked, err := e.Handle(context.Background(), []spoa.Message{{Name: "pfb-check", Args: []spoa.KV{{Key: "src-ip", Value: spoa.StringValue("203.0.113.9")}}}})
	if err != nil || !blocked {
		t.Errorf("Handle: blocked %t, %v; want the last bouncer's block, which the listener counts", blocked, err)
	}
}

// The LAPI's URL saved without its trailing slash is the same LAPI, for the SPOA's answers as for the next bouncer's decisions (#4805).
func TestAnotherSpellingOfTheLAPIURLKeepsTheLastBouncerAnswering(t *testing.T) {
	h := newCSHarness(t, spoaBouncerOn("https://lapi.test/"), true)
	h.next()
	<-h.started
	h.failStarts(true, nil)
	h.set(spoaBouncerOn("https://lapi.test"), true)
	if e := h.next(); e != "start failed" || !h.answers() {
		t.Fatalf("event %q, the last bouncer answers %t; want a failed start and its answer", e, h.answers())
	}
}

// The wait before the first start after a panic is covered too: no start has been tried in it yet (#4805).
func TestTheLastBouncerAnswersTheSPOAInTheWaitAfterAPanic(t *testing.T) {
	h := newCSHarnessRetrying(t, spoaBouncerOn("https://lapi.test/"), true, time.Hour)
	h.next()
	b := <-h.started
	b.once.Do(func() { close(b.done) })
	for deadline := time.Now().Add(time.Minute); h.host.status() != nil; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("STUCK/ENVIRONMENT: the host did not see the panic within a minute")
		}
	}
	if !h.answers() {
		t.Fatal("the last bouncer does not answer the SPOA in the wait after its panic")
	}
}

// The last bouncer answers for the LAPI it ran with, not for one before it, and answers again once a change that could not start is
// taken back (#4805).
func TestTheLastBouncerAnswersForItsOwnLAPIOnly(t *testing.T) {
	h := newCSHarness(t, spoaBouncerOn("https://first.test/"), true)
	h.next()
	<-h.started
	h.set(spoaBouncerOn("https://lapi.test/"), true)
	h.next()
	<-h.started
	h.failStarts(true, nil)
	for _, tc := range []struct {
		url  string
		want bool
	}{{"https://first.test/", false}, {"https://lapi.test/", true}} {
		values := spoaBouncerOn(tc.url)
		values["logLevel"] = "debug"
		h.set(values, true)
		// a start of the settings before the change may still fail first
		for tries := 0; h.next() != "start failed" || h.answers() != tc.want; tries++ {
			if tries == 20 {
				t.Fatalf("the settings name %s: the last bouncer, of https://lapi.test/, answers %t; want %t", tc.url, !tc.want, tc.want)
			}
		}
	}
}
