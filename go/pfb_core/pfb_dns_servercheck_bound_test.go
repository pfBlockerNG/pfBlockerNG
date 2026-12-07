package main

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// deadlineFacts is a platform whose data cannot be read; it records the deadline it was given.
type deadlineFacts struct {
	fileDNS
	deadline time.Time
	bounded  bool
}

func (p *deadlineFacts) Platform(ctx context.Context) (json.RawMessage, error) {
	p.deadline, p.bounded = ctx.Deadline()
	return nil, errors.New("the platform's data is not readable")
}

// Scenario (#4410): the server check answers within its bound, reading the platform's data included, so that DNS
// General, which waits a fixed time for it, gets the answer.
func TestTheCertificateCheckBoundsTheReadOfThePlatformsDataToo(t *testing.T) {
	p := &deadlineFacts{}
	methods := map[string]method{}
	(&pfbDNS{platform: p}).wrap(methods)
	if _, err := methods["CheckUpstreamServers"].call(context.Background(), []byte(`{}`)); err == nil {
		t.Fatal("the check went on without the platform's data")
	}
	if end := time.Now(); !p.bounded || p.deadline.Sub(end) > serverCheckBound {
		t.Errorf("reading the platform's data had deadline %v (bounded %v), %v after the call; want within the check's %v",
			p.deadline, p.bounded, p.deadline.Sub(end), serverCheckBound)
	}
}
