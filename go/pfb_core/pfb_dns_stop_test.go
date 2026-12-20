package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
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

func (p *blockingPlatform) Notice(context.Context, string) error {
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
	h.notice("pfB-DNS forwards to the system's servers")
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

func (p *filingPlatform) Notice(ctx context.Context, text string) error {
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
		h.notice(text)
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
	h.notice("")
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
