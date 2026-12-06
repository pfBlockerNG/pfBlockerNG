package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"sync/atomic"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
)

// blockingFacts is a platform whose read lasts until its context ends.
type blockingFacts struct {
	entered  chan struct{}
	returned *atomic.Bool
}

func (p blockingFacts) Facts(ctx context.Context) (json.RawMessage, error) {
	close(p.entered)
	<-ctx.Done()
	p.returned.Store(true)
	return nil, ctx.Err()
}

func (blockingFacts) Notice(context.Context, string) error { return nil }

// Scenario (#4439): stop ends pfB-DNS's worker and waits for it, even while Core's run goes on (the API server failed): no
// read of the platform outlives the stop.
func TestStopEndsTheWorkerBeforeItReturns(t *testing.T) {
	p := blockingFacts{entered: make(chan struct{}), returned: &atomic.Bool{}}
	h := newPfbDNS(context.Background(), dns.Paths{}, t.TempDir(), p, nil, nil, nil, log.New(io.Discard, "", 0))
	<-p.entered
	h.stop()
	if !p.returned.Load() {
		t.Fatal("stop returned while pfB-DNS's worker was still reading the platform")
	}
}
