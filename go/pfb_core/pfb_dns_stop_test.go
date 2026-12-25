package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime/pprof"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/pinhole"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// blockingPlatform is a platform whose reads last until their context ends and release closes, and whose notices until
// releaseNotice closes, whatever their context.
type blockingPlatform struct {
	fileDNS
	entered                chan struct{} // closed once the first read or notice starts
	once                   sync.Once
	release, releaseNotice chan struct{}
	facts, notices         atomic.Int32 // calls that have returned
}

func (p *blockingPlatform) Platform(ctx context.Context) (json.RawMessage, error) {
	p.once.Do(func() { close(p.entered) })
	<-ctx.Done()
	<-p.release
	p.facts.Add(1)
	return nil, ctx.Err()
}

func (p *blockingPlatform) Notice(context.Context, string, string) error {
	p.once.Do(func() { close(p.entered) })
	<-p.releaseNotice
	p.notices.Add(1)
	return nil
}

func newStopRig(t *testing.T) (*pfbDNS, *blockingPlatform) {
	p := &blockingPlatform{entered: make(chan struct{}), release: make(chan struct{}), releaseNotice: make(chan struct{})}
	return newPfbDNS(context.Background(), dns.Paths{}, t.TempDir(), p, nil, nil, nil, nil, nil, nil, log.New(io.Discard, "", 0)), p
}

// Scenario (#4439): stop ends pfB-DNS's worker and waits for it, even while Core's run goes on (the API server failed): no
// read of the platform outlives the stop.
func TestStopEndsTheWorkerBeforeItReturns(t *testing.T) {
	h, p := newStopRig(t)
	<-p.entered
	time.AfterFunc(100*time.Millisecond, func() { close(p.release) }) // holds the read past the cancel: the order is the assertion
	h.stop()
	if p.facts.Load() != 1 {
		t.Fatal("stop returned while pfB-DNS's worker was still reading the platform")
	}
}

// Scenario (#4439 review): a notice pfB-DNS filed, the forwarder's own at the gateway's stop among them, ends before stop
// returns; a second stop, as Core's run makes, returns too.
func TestStopWaitsForTheNoticesItFiled(t *testing.T) {
	h, p := newStopRig(t)
	<-p.entered
	h.notice(settings.NoticeDNS, "pfB-DNS forwards to the system's servers")
	close(p.release) // the worker ends at the cancel; the notice is held past it: the order is the assertion
	time.AfterFunc(100*time.Millisecond, func() { close(p.releaseNotice) })
	h.stop()
	if p.notices.Load() != 1 {
		t.Fatal("stop returned while a notice to the platform was still being filed")
	}
	h.stop()
}

// filingPlatform files each notice only while the context it was handed lasts: the adapter's command never starts on an
// ended one. With hold set, a notice waits for hold to close or its context to end.
type filingPlatform struct {
	fileDNS
	hold  chan struct{}
	mu    sync.Mutex
	filed []string
	ended []error // the context errors of the notices not filed
	late  int     // the notices handed an already ended context
}

func (p *filingPlatform) Platform(ctx context.Context) (json.RawMessage, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (p *filingPlatform) Notice(ctx context.Context, _, text string) error {
	if ctx.Err() != nil {
		p.mu.Lock()
		p.late++
		p.mu.Unlock()
	}
	if p.hold != nil {
		select {
		case <-p.hold:
		case <-ctx.Done():
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		p.ended = append(p.ended, err)
		return err
	}
	p.filed = append(p.filed, text)
	return nil
}

// stopAfterTERM has Core's run end (TERM), the forwarder file texts as the gateway stops, and pfB-DNS stop.
func stopAfterTERM(t *testing.T, p *filingPlatform, texts ...string) {
	core, term := context.WithCancel(context.Background())
	h := newPfbDNS(core, dns.Paths{}, t.TempDir(), p, nil, nil, nil, nil, nil, nil, log.New(io.Discard, "", 0))
	term()
	for _, text := range texts {
		h.notice(settings.NoticeDNS, text)
	}
	h.stop()
}

// Scenario (#4441): pfB-DNS fell back to the system's servers and Core stops; the dismissal of the fallback notice, which the
// forwarder's Router.Close files as the gateway stops, still reaches the platform, so the notice does not stay on pfSense after
// pfB-DNS has stopped.
func TestTheFallbackNoticeIsDismissedWhenCoreStops(t *testing.T) {
	p := &filingPlatform{}
	stopAfterTERM(t, p, "")
	if len(p.filed) != 1 || p.filed[0] != "" {
		t.Fatalf("notices filed at stop: got %q, want the dismissal [\"\"]", p.filed)
	}
}

// Scenario (#4441 review): a query draining after TERM falls back, then the gateway's stop dismisses the notice; the fallback
// text filed after TERM never reaches the platform, so it cannot land after its dismissal and stay on pfSense.
func TestAFallbackFiledAfterTERMCannotOutliveItsDismissal(t *testing.T) {
	p := &filingPlatform{}
	stopAfterTERM(t, p, "pfB-DNS forwards to the system's servers", "")
	if len(p.filed) != 1 || p.filed[0] != "" {
		t.Fatalf("notices filed at stop: got %q, want the dismissal alone [\"\"]", p.filed)
	}
}

// Scenario (#4441 review): Unbound answers again and the forwarder dismisses its notice just before Core stops; that dismissal,
// still being filed when the stop begins, still reaches the platform (Router.Close files none: the fallback has ended).
func TestADismissalInFlightAtTheStopReachesThePlatform(t *testing.T) {
	p := &filingPlatform{hold: make(chan struct{})}
	h := newPfbDNS(context.Background(), dns.Paths{}, t.TempDir(), p, nil, nil, nil, nil, nil, nil, log.New(io.Discard, "", 0))
	h.notice(settings.NoticeDNS, "")
	go func() { <-h.ctx.Done(); close(p.hold) }() // the platform answers only once the stop has begun
	h.stop()
	if len(p.filed) != 1 || p.filed[0] != "" {
		t.Fatalf("notices filed: got %q (ended: %v), want the dismissal [\"\"]", p.filed, p.ended)
	}
}

// Scenario (#4441): a platform that never answers the dismissal holds Core's stop for a while, not for good: the dismissal
// starts with time left, then ends unfiled and stop returns.
func TestAStuckDismissalDoesNotHoldTheStopForGood(t *testing.T) {
	p := &filingPlatform{hold: make(chan struct{})}
	stopAfterTERM(t, p, "")
	if p.late != 0 || len(p.filed) != 0 || len(p.ended) != 1 {
		t.Fatalf("a held dismissal: handed an ended context %d times, filed %q, ended %v; want 0, none, one", p.late, p.filed, p.ended)
	}
}

// heldPinholes is a platform whose pinholes request lasts until its context ends and release closes.
type heldPinholes struct {
	filingPlatform
	cancelled, release chan struct{}
}

func (p *heldPinholes) Pinholes(ctx context.Context, _ string, _ link.PinholeChange) ([]link.Pinhole, error) {
	<-ctx.Done()
	if ctx.Err() != context.Canceled {
		panic("the request ended by its deadline: the stop did not cancel it")
	}
	close(p.cancelled)
	<-p.release
	return nil, ctx.Err()
}

// Scenario (#5933): a pinholes request is in progress when pfB-DNS stops; the stop cancels it and returns only once it has ended, so
// that Core's run never closes the Outpost link under it. A second stop, as Core's run makes, returns too.
func TestStopWaitsForThePinholesRequestInProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &heldPinholes{cancelled: make(chan struct{}), release: make(chan struct{})}
		h := newPfbDNS(t.Context(), dns.Paths{}, t.TempDir(), p, nil, nil, nil, nil, nil, nil, log.New(io.Discard, "", 0))
		h.pinholes.Protect(pinhole.Protection{Interfaces: []string{"em1"}})
		synctest.Wait() // the request is in progress
		stopped := make(chan struct{})
		go func() { h.stop(); close(stopped) }()
		<-p.cancelled
		synctest.Wait() // the stop has returned, or waits for the request
		select {
		case <-stopped:
			t.Error("stop returned while a pinholes request was still in progress")
		default:
		}
		close(p.release)
		<-stopped
		h.stop()
	})
}

// Scenario (#5933): Core's API cannot listen, after pfB-DNS was started; run stops pfB-DNS before it returns, although its context
// goes on: every goroutine that run started, which has its label, ends.
func TestRunStopsPfbDNSWhenTheAPICannotListen(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file") // no folder: no socket can be made in it
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	started, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr syncBuffer
	pprof.Do(started, pprof.Labels("core", t.Name()), func(ctx context.Context) {
		code := run(ctx, []string{"--socket", filepath.Join(file, "s"), "--state-dir", filepath.Join(dir, "state"), "--dns-host", "--dns-only",
			"--db-dir", filepath.Join(dir, "db"), "--log-dir", filepath.Join(dir, "log")}, &stderr)
		if code != 1 || !strings.Contains(stderr.String(), "cannot listen on ") {
			t.Fatalf("run = %d, %q; want 1 as the API cannot listen", code, stderr.String())
		}
	})
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) { // one that has done its work may still be ending
		var left strings.Builder
		_ = pprof.Lookup("goroutine").WriteTo(&left, 1)
		if !strings.Contains(left.String(), `"core":"`+t.Name()+`"`) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutines that run started are left after it returned:\n%s", left.String())
		}
	}
}
