package main

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/crowdsec"
)

// A refused Config whose tables cannot be emptied either is logged once, however often the flush is tried again.
func TestARefusedConfigWithAFailingFlushIsLoggedOnce(t *testing.T) {
	h := newCSHarness(t, bouncerOn("https://lapi.test/"), true)
	h.next()
	<-h.started
	h.mu.Lock()
	h.failing, h.failWith = true, fmt.Errorf("%w: api_url must be an http:// or https:// URL", crowdsec.ErrConfig)
	h.flushes = []error{errors.New("pfctl: timed out"), errors.New("pfctl: timed out"), errors.New("pfctl: timed out")}
	h.mu.Unlock()
	h.set(bouncerOn("ftp://lapi.test/"), true)
	for range 3 {
		if e := h.next(); e != "start failed" {
			t.Fatalf("event = %q; want the refused start", e)
		}
		if e := h.next(); e != "flush failed" {
			t.Fatalf("event = %q; want the failed flush", e)
		}
	}
	h.mu.Lock()
	refusals := slices.Clone(h.refusals)
	h.mu.Unlock()
	if len(refusals) != 1 {
		t.Fatalf("the bouncer's log got %q; want the refusal once", refusals)
	}
}

// A refusal logged before the bouncer was turned off is logged again when it is turned on and refused the same way: the log
// may have rotated since, and the Status subtab must still show why.
func TestARefusalIsLoggedAgainAfterTheBouncerWasOff(t *testing.T) {
	h := newCSHarness(t, bouncerOn("https://lapi.test/"), true)
	h.next()
	<-h.started
	h.mu.Lock()
	h.failing = true
	h.mu.Unlock()
	h.set(bouncerOn("https://other.lapi.test/"), true)
	if e := h.next(); e != "start failed" {
		t.Fatalf("event = %q; want the failed start", e)
	}
	h.set(map[string]any{}, true) // off: the tables the bouncer filled are emptied, which shows the host saw it off
	for e := h.next(); e != "flush"; e = h.next() {
		if e != "start failed" {
			t.Fatalf("event = %q; want the failed start tried again until the bouncer is off", e)
		}
	}
	h.set(bouncerOn("https://other.lapi.test/"), true)
	for range 2 { // the second, tried again, comes after the host had the first logged
		if e := h.next(); e != "start failed" {
			t.Fatalf("event = %q; want the failed start", e)
		}
	}
	h.mu.Lock()
	refusals := slices.Clone(h.refusals)
	h.mu.Unlock()
	if len(refusals) != 2 {
		t.Fatalf("the bouncer's log got %q; want the refusal again after the bouncer was off", refusals)
	}
}
