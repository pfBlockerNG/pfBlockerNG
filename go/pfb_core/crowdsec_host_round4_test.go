package main

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// A flush failure logged before the bouncer last ran is logged again when the next flush fails the same way.
func TestAFlushFailureIsLoggedAgainAfterTheBouncerRan(t *testing.T) {
	h := newCSHarness(t, bouncerOn("https://lapi.test/"), true)
	h.next()
	<-h.started
	h.mu.Lock()
	h.flushErr = errors.New("pfctl: timed out") // every flush fails, so none succeeds before the bouncer runs again
	h.mu.Unlock()
	h.set(map[string]any{}, true)
	if e := h.next(); e != "flush failed" {
		t.Fatalf("event = %q; want the failed flush", e)
	}
	h.set(bouncerOn("https://lapi.test/"), true)
	for e := h.next(); e != "start https://lapi.test/"; e = h.next() {
		if e != "flush failed" {
			t.Fatalf("event = %q; want the failed flush tried again until the bouncer starts", e)
		}
	}
	<-h.started
	h.mu.Lock()
	h.logs = nil
	h.mu.Unlock()
	h.set(map[string]any{}, true)
	for range 2 { // the second, tried again, comes after the host logged the first
		if e := h.next(); e != "flush failed" {
			t.Fatalf("event = %q; want the failed flush", e)
		}
	}
	h.mu.Lock()
	logged := slices.Clone(h.logs)
	h.mu.Unlock()
	if len(logged) != 1 || !strings.Contains(logged[0], "could not be emptied") {
		t.Fatalf("logged %q; want the flush failure logged again", logged)
	}
}

// Core's own line about a refused start never carries the key, as the bouncer's does not.
func TestCoresLineAboutARefusedStartRedactsTheKey(t *testing.T) {
	const key = "s3cretBouncerKey-1234567890"
	h := newCSHarness(t, map[string]any{}, true)
	h.next() // flush
	h.mu.Lock()
	h.failing, h.failWith = true, errors.New("the LAPI said: bad key "+key)
	h.mu.Unlock()
	h.set(bouncerOn("https://lapi.test/"), true)
	for range 2 { // the second, tried again, comes after the host logged the first
		if e := h.next(); e != "start failed" {
			t.Fatalf("event = %q; want the failed start", e)
		}
	}
	h.mu.Lock()
	logged := slices.Clone(h.logs)
	h.mu.Unlock()
	if len(logged) != 1 || strings.Contains(logged[0], key) || !strings.Contains(logged[0], "[redacted]") {
		t.Fatalf("logged %q; want the line with the key redacted", logged)
	}
}
