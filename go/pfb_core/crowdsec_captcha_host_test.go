package main

import (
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
		CaptchaProvider: "turnstile", CaptchaSiteKey: "site", CaptchaSecret: "secret", CaptchaKeyFile: "/db/crowdsec_captcha.key"}
	if b.cfg != want {
		t.Fatalf("config = %+v; want %+v", b.cfg, want)
	}
}
