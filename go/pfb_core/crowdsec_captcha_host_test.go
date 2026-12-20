package main

import (
	"fmt"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/crowdsec"
)

// #4767: the captcha settings reach the bouncer with SPOA on, with the node's signing key in Core's database folder; SPOA off, none.
func TestTheCaptchaSettingsReachTheBouncerWithSPOA(t *testing.T) {
	values := bouncerOn("https://lapi.test/")
	values["captchaProvider"], values["captchaSiteKey"], values["captchaSecret"] = "turnstile", "site", "secret"
	h := newCSHarness(t, values, true)
	h.next()
	if b := <-h.started; b.cfg.CaptchaProvider != "" || b.cfg.CaptchaSecret != "" || b.cfg.CaptchaKeyFile != "" {
		t.Fatalf("SPOA off: config %+v carries the captcha", b.cfg)
	}
	values["spoa"] = true
	h.set(values, true)
	h.next()
	b := <-h.started
	want := crowdsec.Config{APIURL: "https://lapi.test/", APIKey: "s3cretBouncerKey-1234567890", LogLevel: "info", SPOA: true,
		CaptchaProvider: "turnstile", CaptchaSiteKey: "site", CaptchaSecret: "secret", CaptchaKeyFile: "/db/crowdsec_captcha.key",
		DecisionsFile: h.host.decisionsFile}
	if b.cfg != want {
		t.Fatalf("config = %+v; want %+v", b.cfg, want)
	}
}

// A settings change hands the bouncer it stops to the start of the next, which keeps its SPOA decisions while the LAPI connection
// is the same (#4792); a bouncer started while none ran is handed none.
func TestASettingsChangeHandsTheStoppedBouncerToTheNext(t *testing.T) {
	values := bouncerOn("https://lapi.test/")
	values["spoa"] = true
	h := newCSHarness(t, values, true)
	if e := h.next(); e != "start https://lapi.test/" {
		t.Fatalf("event = %q; want a start", e)
	}
	first := <-h.started
	if first.prev != nil {
		t.Fatalf("the first bouncer was handed %p; want none", first.prev)
	}
	values["captchaProvider"], values["captchaSiteKey"], values["captchaSecret"] = "turnstile", "site", "secret"
	h.set(values, true)
	if e := h.next(); e != "start https://lapi.test/" {
		t.Fatalf("event = %q; want a start", e)
	}
	if second := <-h.started; second.prev != first {
		t.Fatalf("after a captcha change the next bouncer was handed %p; want the one it replaced, %p", second.prev, first)
	}
}

// The bouncer a settings change stopped is handed to the start that finally succeeds, after starts that failed, and a bouncer that
// stopped on its own (a panic) is handed to the one started in its place (#4792).
func TestTheLastBouncerIsHandedOnAfterAFailedStartOrAPanic(t *testing.T) {
	values := bouncerOn("https://lapi.test/")
	values["spoa"] = true
	h := newCSHarness(t, values, true)
	h.next()
	first := <-h.started
	h.mu.Lock()
	h.failing = true
	h.mu.Unlock()
	values["captchaProvider"], values["captchaSiteKey"], values["captchaSecret"] = "turnstile", "site", "secret"
	h.set(values, true)
	if e := h.next(); e != "start failed" {
		t.Fatalf("event = %q; want the failed start", e)
	}
	h.mu.Lock()
	h.failing = false
	h.mu.Unlock()
	for e := h.next(); e != "start https://lapi.test/"; e = h.next() {
		if e != "start failed" {
			t.Fatalf("event = %q; want the failed start tried again until it succeeds", e)
		}
	}
	second := <-h.started
	if second.prev != first {
		t.Fatalf("after a failed start the next bouncer was handed %p; want the one the settings change stopped, %p", second.prev, first)
	}

	second.once.Do(func() { close(second.done) })
	if e := h.next(); e != "start https://lapi.test/" {
		t.Fatalf("event = %q; want the bouncer started again", e)
	}
	if third := <-h.started; third.prev != second {
		t.Fatalf("after a panic the next bouncer was handed %p; want the one that stopped, %p", third.prev, second)
	}
}

// A bouncer started after the settings turned the bouncer off, or were refused, is handed none: either emptied the tables, and the
// SPOA starts as empty (#4792).
func TestABouncerStartedAfterTheTablesWereEmptiedIsHandedNone(t *testing.T) {
	for name, refused := range map[string]bool{"turned off": false, "settings refused": true} {
		t.Run(name, func(t *testing.T) {
			values := bouncerOn("https://lapi.test/")
			values["spoa"] = true
			h := newCSHarness(t, values, true)
			h.next()
			<-h.started
			if refused {
				h.mu.Lock()
				h.failing, h.failWith = true, fmt.Errorf("%w: api_url", crowdsec.ErrConfig)
				h.mu.Unlock()
				h.set(bouncerOn("https://bad.test/"), true)
				if e := h.next(); e != "start failed" {
					t.Fatalf("event = %q; want the start refused", e)
				}
			} else {
				h.set(map[string]any{}, true)
			}
			if e := h.next(); e != "flush" {
				t.Fatalf("event = %q; want the tables emptied", e)
			}
			h.mu.Lock()
			h.failing = false
			h.mu.Unlock()
			h.set(values, true)
			h.next()
			if b := <-h.started; b.prev != nil {
				t.Fatalf("the next bouncer was handed %p; want none", b.prev)
			}
		})
	}
}
