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
	entered                chan struct{} // closed once the first read or notice starts
	once                   sync.Once
	release, releaseNotice chan struct{}
	facts, notices         atomic.Int32 // calls that have returned
}

func (p *blockingPlatform) Facts(ctx context.Context) (json.RawMessage, error) {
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
	return newPfbDNS(context.Background(), dns.Paths{}, t.TempDir(), p, nil, nil, nil, log.New(io.Discard, "", 0)), p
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
// ended one. A held platform keeps each notice until that context ends.
type filingPlatform struct {
	held  bool
	mu    sync.Mutex
	filed []string
}

func (p *filingPlatform) Facts(ctx context.Context) (json.RawMessage, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func (p *filingPlatform) Notice(ctx context.Context, text string) error {
	if p.held {
		<-ctx.Done()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.filed = append(p.filed, text)
	return nil
}

// stopAfterTERM has Core's run end (TERM) and pfB-DNS stop, the forwarder dismissing its fallback notice as the gateway stops.
func stopAfterTERM(t *testing.T, p *filingPlatform) {
	core, term := context.WithCancel(context.Background())
	h := newPfbDNS(core, dns.Paths{}, t.TempDir(), p, nil, nil, nil, log.New(io.Discard, "", 0))
	term()
	h.notice("") // what the forwarder's Router.Close files at the gateway's stop: Core's run has already ended
	h.stop()
}

// Scenario (#4441): pfB-DNS fell back to the system's servers and Core stops; the dismissal of the fallback notice still
// reaches the platform, so the notice does not stay on pfSense after pfB-DNS has stopped.
func TestTheFallbackNoticeIsDismissedWhenCoreStops(t *testing.T) {
	p := &filingPlatform{}
	stopAfterTERM(t, p)
	if len(p.filed) != 1 || p.filed[0] != "" {
		t.Fatalf("notices filed at stop: got %q, want the dismissal [\"\"]", p.filed)
	}
}

// Scenario (#4441): a platform that never answers the dismissal does not hold Core's stop past its own bound: stop returns.
func TestAStuckDismissalDoesNotHoldTheStop(t *testing.T) {
	p := &filingPlatform{held: true}
	stopAfterTERM(t, p)
	if len(p.filed) != 0 {
		t.Fatalf("a held notice was filed: %q", p.filed)
	}
}
