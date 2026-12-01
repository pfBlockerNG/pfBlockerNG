package main

import (
	"fmt"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/crowdsec"
)

// A start that keeps failing the same way is logged once, under the bouncer's own tag (which the Status subtab shows) as well as
// in Core's log, however often Core tries again.
func TestARepeatingRefusalReachesTheBouncersLogOnce(t *testing.T) {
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
	refusals := slices.Clone(h.refusals)
	h.mu.Unlock()
	if !slices.Equal(refusals, []string{"LAPI client: refused"}) {
		t.Fatalf("the bouncer's log got %q; want the refusal once", refusals)
	}
}

// A Config the bouncer refuses (a URL it cannot use) is the bouncer off: its tables are emptied, not left holding bans nothing
// updates, and Core waits for the settings to change instead of trying again.
func TestARefusedConfigEmptiesTheTablesAndIsNotTriedAgain(t *testing.T) {
	h := newCSHarness(t, bouncerOn("https://lapi.test/"), true)
	h.next()
	<-h.started
	h.mu.Lock()
	h.failing, h.failWith = true, fmt.Errorf("%w: api_url must be an http:// or https:// URL", crowdsec.ErrConfig)
	h.mu.Unlock()
	h.set(bouncerOn("ftp://lapi.test/"), true)
	if e := h.next(); e != "start failed" {
		t.Fatalf("event = %q; want the refused start", e)
	}
	if e := h.next(); e != "flush" {
		t.Fatalf("event = %q; want the tables emptied", e)
	}
	h.quiet()
}
