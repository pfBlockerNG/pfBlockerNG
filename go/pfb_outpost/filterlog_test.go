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

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/eventsend"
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
	logged []string
	answer func(coreCall) (int, error)
}

func newReaderRig(t *testing.T) *readerRig {
	t.Helper()
	r := &readerRig{logRig: newLogRig(t)}
	r.reader = newFilterReader(r.path, func(ctx context.Context, body []byte) (int, error) {
		if _, bounded := ctx.Deadline(); !bounded {
			t.Error("a call that Core never answers would hold up the reader for good")
		}
		var c coreCall
		if err := json.Unmarshal(body, &c); err != nil {
			t.Errorf("Core cannot read %s: %v", body, err)
		}
		r.calls = append(r.calls, c)
		if r.answer != nil {
			return r.answer(c)
		}
		return http.StatusOK, nil
	}, func(format string, args ...any) { r.logged = append(r.logged, fmt.Sprintf(format, args...)) })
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
	n := 2*eventsend.Batch + 7
	r.block(1, n)
	r.reader.step(t.Context())
	if got := r.took(0); !slices.Equal(got, count(1, n)) {
		t.Errorf("Core got %d events, want %d in order", len(got), n)
	}
	ids := map[string]bool{}
	for _, c := range r.calls {
		if len(c.Events) > eventsend.Batch || c.Lost != 0 || ids[c.RequestID] {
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

// Scenario (#4723): while Core is down the newest eventsend.Queued events are kept, and Core learns how many were lost.
func TestEventsOverTheBoundAreCounted(t *testing.T) {
	r := newReaderRig(t)
	r.answer = func(coreCall) (int, error) { return 0, errDown }
	r.block(1, 10)
	r.reader.step(t.Context()) // these wait as the unanswered call
	r.block(11, eventsend.Queued+25)
	r.reader.step(t.Context())
	r.answer = nil
	before := len(r.calls)
	r.reader.step(t.Context())
	lost := 0
	for _, c := range r.calls[before:] {
		lost += c.Lost
	}
	if want := append(count(1, 10), count(36, eventsend.Queued)...); !slices.Equal(r.took(before), want) || lost != 25 {
		t.Errorf("Core got %d events and %d lost, want %d and 25", len(r.took(before)), lost, len(want))
	}
}

// The bound holds while a long backlog is read, not only after it.
func TestTheQueueStaysBoundedWhileTheLogIsRead(t *testing.T) {
	r := newReaderRig(t)
	r.answer = func(coreCall) (int, error) { return 0, errDown }
	held, read := 0, r.reader.rules.pfctl
	r.reader.rules.pfctl = func(ctx context.Context, args ...string) ([]byte, error) {
		held = max(held, r.reader.queue.Len())
		return read(ctx, args...)
	}
	r.block(1, 2*eventsend.Queued)
	r.write("Dec 16 09:40:01 pfSense filterlog[1]: " + strings.Replace(blockedTCP, "177400401", "4242", 1) + "\n") // has pfctl run at the end
	r.reader.step(t.Context())
	if held != eventsend.Queued {
		t.Errorf("the queue held %d events at the end of the log, want %d", held, eventsend.Queued)
	}
	if len(r.calls) != 1 { // each may wait as long as one call may take
		t.Errorf("the step called a Core that is down %d times, want once", len(r.calls))
	}
}

// Core is back when the queue is full and the log has more: the events are sent before any is dropped.
func TestAFullQueueLosesNothingOnceCoreIsBack(t *testing.T) {
	r := newReaderRig(t)
	r.answer = func(coreCall) (int, error) { return 0, errDown }
	r.block(1, eventsend.Batch+eventsend.Queued)
	r.reader.step(t.Context())
	r.answer = nil
	before := len(r.calls)
	r.block(eventsend.Batch+eventsend.Queued+1, 200)
	r.reader.step(t.Context())
	if got := r.took(before); !slices.Equal(got, count(1, eventsend.Batch+eventsend.Queued+200)) {
		t.Errorf("Core got %d events, want %d in order", len(got), eventsend.Batch+eventsend.Queued+200)
	}
}

// What was dropped while a call waited still counts when Core then fails that call.
func TestAFailedCallAddsToWhatWasLost(t *testing.T) {
	r := newReaderRig(t)
	r.answer = func(coreCall) (int, error) { return 0, errDown }
	r.block(1, 10)
	r.reader.step(t.Context())
	r.block(11, eventsend.Queued+25)
	r.reader.step(t.Context())
	r.answer = func(c coreCall) (int, error) {
		if c.Events[0].Ports.Source == 1 {
			return http.StatusInternalServerError, nil
		}
		return http.StatusOK, nil
	}
	before := len(r.calls)
	r.reader.step(t.Context())
	if got := r.calls[before+1].Lost; got != 35 {
		t.Errorf("the call after the failed one tells of %d lost events, want 25 dropped and 10 of the call", got)
	}
}

// Two failures of one step are both in the log, on one line.
func TestBothFailuresOfAStepAreLogged(t *testing.T) {
	r := newReaderRig(t)
	r.block(1, 1)
	r.reader.step(t.Context()) // reads the rules
	r.answer = func(coreCall) (int, error) { return 0, errDown }
	r.reader.rules.pfctl = func(context.Context, ...string) ([]byte, error) { return nil, errors.New("pfctl: busy") }
	r.reader.rules.reloaded()
	r.block(2, 1)
	r.reader.step(t.Context())
	if len(r.logged) != 1 || !strings.Contains(r.logged[0], "pfctl: busy; "+errDown.Error()) {
		t.Errorf("logged %q, want one line with both", r.logged)
	}
}

// A failure is logged once until it changes, and again when it comes back.
func TestAFailureIsLoggedOnce(t *testing.T) {
	r := newReaderRig(t)
	r.answer = func(coreCall) (int, error) { return 0, errDown }
	step := func(want int) {
		t.Helper()
		r.reader.step(t.Context())
		if len(r.logged) != want {
			t.Fatalf("logged %q, want %d lines", r.logged, want)
		}
	}
	r.block(1, 1)
	step(1)
	step(1)
	if !strings.Contains(r.logged[0], errDown.Error()) {
		t.Errorf("logged %q, want the reason", r.logged[0])
	}
	r.answer = nil
	step(1)
	r.answer = func(coreCall) (int, error) { return 0, errDown }
	r.block(2, 1)
	step(2)
}

// A burst larger than the bound is no loss while Core takes the events.
func TestABurstOverTheBoundIsSentWhileItIsRead(t *testing.T) {
	r := newReaderRig(t)
	r.block(1, eventsend.Queued+eventsend.Batch)
	r.reader.step(t.Context())
	if got := r.took(0); !slices.Equal(got, count(1, eventsend.Queued+eventsend.Batch)) {
		t.Errorf("Core got %d events, want %d", len(got), eventsend.Queued+eventsend.Batch)
	}
}

// A whole call goes to Core at once: the line after it may have pfctl run, which can take a minute.
func TestAWholeCallDoesNotWaitForTheNextLine(t *testing.T) {
	r := newReaderRig(t)
	sent, read := 0, r.reader.rules.pfctl
	r.reader.rules.pfctl = func(ctx context.Context, args ...string) ([]byte, error) {
		sent = len(r.took(0))
		return read(ctx, args...)
	}
	r.block(1, eventsend.Batch)
	r.write("Dec 16 09:40:01 pfSense filterlog[1]: " + strings.Replace(blockedTCP, "177400401", "4242", 1) + "\n") // has pfctl run
	r.reader.step(t.Context())
	if sent != eventsend.Batch {
		t.Errorf("Core had %d events when pfctl ran for the last line, want %d", sent, eventsend.Batch)
	}
}

// A call Core answers with a refusal or a failure does not hold up the ones after it, since Core gives a repeat the same answer: its
// events count as lost, and so do the lost ones it told of.
func TestACallCoreFailsIsCountedAndPassed(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusNotFound, http.StatusInternalServerError} {
		r := newReaderRig(t)
		r.answer = func(c coreCall) (int, error) {
			if c.Events[0].Ports.Source <= eventsend.Batch+1 {
				return status, nil
			}
			return http.StatusOK, nil
		}
		r.block(1, 2*eventsend.Batch+2)
		r.reader.step(t.Context())
		if len(r.calls) != 3 {
			t.Fatalf("%d: %d calls, want 3", status, len(r.calls))
		}
		if c := r.calls[2]; c.Lost != 2*eventsend.Batch || len(c.Events) != 2 {
			t.Errorf("%d: the last call has %d events and %d lost, want 2 and %d", status, len(c.Events), c.Lost, 2*eventsend.Batch)
		}
	}
}

// A host whose time zone was changed has the new one's times in its log, and the process still the old one's.
func TestTheLogsTimesAreInTheHostsZone(t *testing.T) {
	zone, err := os.ReadFile("/usr/share/zoneinfo/Asia/Kolkata")
	if err != nil {
		t.Skipf("the host has no zoneinfo: %v", err)
	}
	old := zoneFile
	t.Cleanup(func() { zoneFile = old })
	zoneFile = filepath.Join(t.TempDir(), "localtime")
	r := newReaderRig(t)
	if err := os.WriteFile(zoneFile, zone, 0o600); err != nil {
		t.Fatal(err)
	}
	kolkata := time.FixedZone("", 5*3600+1800)
	when := time.Now().Add(-time.Minute).In(kolkata).Truncate(time.Second)
	r.write(when.Format("Jan _2 15:04:05") + " pfSense filterlog[1]: " + blockedTCP + "\n")
	r.reader.step(t.Context())
	if len(r.calls) != 1 || !r.calls[0].Events[0].Time.Equal(when) {
		t.Errorf("calls %+v, want one event of %v", r.calls, when)
	}
}

// The step after one whose pfctl failed asks it again.
func TestAFailedReadOfTheRulesEndsWithItsStep(t *testing.T) {
	r := newReaderRig(t)
	out, runs := "", 0
	r.reader.rules = rigRules(t, &out, &runs)
	r.block(1, 2)
	r.reader.step(t.Context())
	out = recordedRules
	r.block(3, 1)
	r.reader.step(t.Context())
	if got := r.took(0); !slices.Equal(got, []int{3}) || runs != 2 {
		t.Errorf("Core got %v after %d runs of pfctl, want the second step's line after 2", got, runs)
	}
}

// Scenario (#4723): PHP's FilterReloaded, on its way to Core, has the reader read pf's rules again.
func TestFilterReloadedHasTheRulesReadAgain(t *testing.T) {
	r := newReaderRig(t)
	h := (&supervisor{firewall: r.reader, logf: t.Logf}).proxy()
	call := func(method string) {
		defer func() { // Core is down: the proxy aborts the request once it forwards it
			if p := recover(); p != nil && p != http.ErrAbortHandler {
				panic(p)
			}
		}()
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
	o := startWith(t, time.Second, append(exitedBefore(t), "--filter-log", log))
	write := func(port string) {
		f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString("Dec 16 09:40:01 pfSense filterlog[1]: " + strings.Replace(blockedTCP, "8435", port, 1) + "\n"); err != nil {
			t.Fatal(err)
		}
	}
	sent := func(port string) func() bool {
		return func() bool {
			b, _ := os.ReadFile(taken)
			return strings.Count(string(b), `"ports":{"source":`+port+`,`) == 1
		}
	}
	write("1111")
	waitFor(t, sent("1111"))
	write("1112")
	waitFor(t, sent("1112")) // the next call is under way: the first one was answered, so nothing may repeat it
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
