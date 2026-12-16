package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

// coreCall is one FirewallEvents call as Core reads it.
type coreCall struct {
	RequestID string           `json:"requestId"`
	Lost      int              `json:"lost"`
	Events    []firewall.Event `json:"events"`
}

// readerRig is a reader over a log the test writes and a Core that answers with answer (200 when nil).
type readerRig struct {
	*logRig
	reader *filterReader
	calls  []coreCall
	answer func(coreCall) (int, error)
}

func newReaderRig(t *testing.T) *readerRig {
	t.Helper()
	r := &readerRig{logRig: newLogRig(t)}
	r.reader = newFilterReader(r.path, func(_ context.Context, body []byte) (int, error) {
		var c coreCall
		if err := json.Unmarshal(body, &c); err != nil {
			t.Errorf("Core cannot read %s: %v", body, err)
		}
		r.calls = append(r.calls, c)
		if r.answer != nil {
			return r.answer(c)
		}
		return http.StatusOK, nil
	}, t.Logf)
	t.Cleanup(r.reader.log.close)
	out, runs := recordedRules, 0
	r.reader.rules = rigRules(t, &out, &runs)
	r.reopen()
	r.reader.step(t.Context())
	return r
}

// block writes n blocks from source port first on, one line each.
func (r *readerRig) block(first, n int) {
	var b strings.Builder
	for p := first; p < first+n; p++ {
		b.WriteString("Dec 16 09:40:01 pfSense filterlog[1]: " + strings.Replace(blockedTCP, ",8435,", fmt.Sprintf(",%d,", p), 1) + "\n")
	}
	r.write(b.String())
}

// took are the source ports of the events of the calls from the nth on.
func (r *readerRig) took(from int) (ports []int) {
	for _, c := range r.calls[from:] {
		for _, e := range c.Events {
			ports = append(ports, int(e.Ports.Source))
		}
	}
	return ports
}

func count(from, n int) (ports []int) {
	for p := from; p < from+n; p++ {
		ports = append(ports, p)
	}
	return ports
}

var errDown = errors.New("Core is not running")

func TestEventsReachCoreInOrderAndInBoundedCalls(t *testing.T) {
	r := newReaderRig(t)
	r.write("Dec 16 09:40:01 pfSense filterlog[1]: 8,,,1000000103,em0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,192.0.2.9,192.168.89.15,1,2,0,S\n")
	r.reader.step(t.Context())
	if len(r.calls) != 0 {
		t.Fatalf("a line of another rule was sent: %+v", r.calls)
	}
	n := 2*filterBatch + 7
	r.block(1, n)
	r.reader.step(t.Context())
	if got := r.took(0); !slices.Equal(got, count(1, n)) {
		t.Errorf("Core got %d events, want %d in order", len(got), n)
	}
	ids := map[string]bool{}
	for _, c := range r.calls {
		if len(c.Events) > filterBatch || c.Lost != 0 || ids[c.RequestID] {
			t.Errorf("call %q has %d events and %d lost", c.RequestID, len(c.Events), c.Lost)
		}
		ids[c.RequestID] = true
	}
	before := len(r.calls)
	r.reader.step(t.Context())
	if len(r.calls) != before {
		t.Error("a step with no new line called Core")
	}
}

// Scenario (#4723): the events of the time Core is down reach it once it is back. A call it did not answer is repeated as it
// was, so that Core, which may have taken it, knows it by its requestId.
func TestEventsWaitForCore(t *testing.T) {
	r := newReaderRig(t)
	r.answer = func(coreCall) (int, error) { return 0, errDown }
	r.block(1, 3)
	r.reader.step(t.Context())
	r.block(4, 2)
	r.reader.step(t.Context())
	r.answer = func(coreCall) (int, error) { return http.StatusServiceUnavailable, nil }
	r.reader.step(t.Context())
	if len(r.calls) != 3 {
		t.Fatalf("%d calls, want one for each step", len(r.calls))
	}
	for _, c := range r.calls {
		if c.RequestID != r.calls[0].RequestID || len(c.Events) != 3 {
			t.Errorf("a repeat is call %q with %d events, want %q with 3", c.RequestID, len(c.Events), r.calls[0].RequestID)
		}
	}
	r.answer = nil
	before := len(r.calls)
	r.reader.step(t.Context())
	if got := r.took(before); !slices.Equal(got, count(1, 5)) {
		t.Errorf("Core got %v once back, want 1 to 5", got)
	}
}

// Scenario (#4723): while Core is down the newest filterQueued events are kept, and Core learns how many were lost.
func TestEventsOverTheBoundAreCounted(t *testing.T) {
	r := newReaderRig(t)
	r.answer = func(coreCall) (int, error) { return 0, errDown }
	r.block(1, 10)
	r.reader.step(t.Context()) // these wait as the unanswered call
	r.block(11, filterQueued+25)
	r.reader.step(t.Context())
	r.answer = nil
	before := len(r.calls)
	r.reader.step(t.Context())
	lost := 0
	for _, c := range r.calls[before:] {
		lost += c.Lost
	}
	if want := append(count(1, 10), count(36, filterQueued)...); !slices.Equal(r.took(before), want) || lost != 25 {
		t.Errorf("Core got %d events and %d lost, want %d and 25", len(r.took(before)), lost, len(want))
	}
}

// A burst larger than the bound is no loss while Core takes the events.
func TestABurstOverTheBoundIsSentWhileItIsRead(t *testing.T) {
	r := newReaderRig(t)
	r.block(1, filterQueued+filterBatch)
	r.reader.step(t.Context())
	if got := r.took(0); !slices.Equal(got, count(1, filterQueued+filterBatch)) {
		t.Errorf("Core got %d events, want %d", len(got), filterQueued+filterBatch)
	}
}

// A call Core refuses for good does not hold up the ones after it: its events count as lost.
func TestARefusedCallIsCountedAndPassed(t *testing.T) {
	r := newReaderRig(t)
	r.answer = func(c coreCall) (int, error) {
		if c.Events[0].Ports.Source == 1 {
			return http.StatusBadRequest, nil
		}
		return http.StatusOK, nil
	}
	r.block(1, filterBatch+2)
	r.reader.step(t.Context())
	if len(r.calls) != 2 {
		t.Fatalf("%d calls, want 2", len(r.calls))
	}
	if c := r.calls[1]; c.Lost != filterBatch || len(c.Events) != 2 {
		t.Errorf("the second call has %d events and %d lost, want 2 and %d", len(c.Events), c.Lost, filterBatch)
	}
}

// Scenario (#4723): PHP's FilterReloaded, on its way to Core, has the reader read pf's rules again.
func TestFilterReloadedHasTheRulesReadAgain(t *testing.T) {
	r := newReaderRig(t)
	h := (&supervisor{firewall: r.reader, logf: t.Logf}).proxy()
	call := func(method string) {
		defer func() { _ = recover() }() // Core is down: the proxy aborts the request once it forwards it
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/"+method, strings.NewReader("{}")))
	}
	call("GetVersion")
	if r.reader.rules.stale.Load() {
		t.Error("another method marks the rules stale")
	}
	call("FilterReloaded")
	if !r.reader.rules.stale.Load() {
		t.Error("FilterReloaded leaves the rules as they were")
	}
}

// Scenario (#4723): with --filter-log the running Outpost sends the log's events to Core, and those written while Core was
// down to the next one.
func TestTheOutpostSendsTheFilterLogsEventsToCore(t *testing.T) {
	dir := t.TempDir()
	log, taken := filepath.Join(dir, "filter.log"), filepath.Join(dir, "taken")
	t.Setenv(fakeEventsEnv, taken)
	oldRun, oldEvery := pf.run, filterEvery
	pf.run = func(context.Context, ...string) ([]byte, error) { return []byte(recordedRules), nil }
	filterEvery = 10 * time.Millisecond
	t.Cleanup(func() { pf.run, filterEvery = oldRun, oldEvery })
	o := startWith(t, time.Second, []string{"--filter-log", log})
	write := func(port string) {
		f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		_, _ = f.WriteString("Dec 16 09:40:01 pfSense filterlog[1]: " + strings.Replace(blockedTCP, "8435", port, 1) + "\n")
	}
	sent := func(port string) func() bool {
		return func() bool {
			b, _ := os.ReadFile(taken)
			return strings.Count(string(b), `"ports":{"source":`+port+`,`) == 1
		}
	}
	write("1111")
	waitFor(t, sent("1111"))
	first := o.corePID(t)
	if err := syscall.Kill(first, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { _, err := os.Stat(o.pidfile); return err != nil })
	write("2222")
	waitFor(t, sent("2222"))
	if o.corePID(t) == first {
		t.Error("the dead Core took the event")
	}
	if !sent("1111")() {
		t.Error("the first event was sent again")
	}
}
