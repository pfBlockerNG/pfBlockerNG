package crowdsec

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// handoverBody is the LAPI's full set the first bouncer pulls: one ban, one captcha.
const handoverBody = `{"new":[
 {"id":1,"origin":"crowdsec","type":"ban","scope":"Ip","value":"198.51.100.10","duration":"4h","scenario":"s"},
 {"id":2,"origin":"crowdsec","type":"captcha","scope":"Ip","value":"192.0.2.50","duration":"4h","scenario":"s"}
],"deleted":[]}`

// handover runs a bouncer with SPOA on until its first pull, stops it as a settings change does, has the LAPI fail from then on, and
// starts the next bouncer with next, given the stopped one. It returns the next bouncer once its own first pull failed: what it
// answers then comes from no pull of its own.
func handover(t *testing.T, next func(first Config) Config) *Bouncer {
	t.Helper()
	lapi := newStubLAPI(t, ok(handoverBody))
	first := Config{APIURL: lapi.srv.URL + "/", APIKey: testKey, SPOA: true}
	until := func(b *Bouncer, what string, done func(*Status) bool) {
		t.Helper()
		for deadline := time.Now().Add(time.Minute); ; time.Sleep(10 * time.Millisecond) {
			if st := b.Status(); st != nil && done(st) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("STUCK/ENVIRONMENT: %s not within a minute; status %+v", what, b.Status())
			}
		}
	}
	b1, err := start(first, textPort(io.Discard), new(slog.LevelVar), newFakeTables(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b1.Stop)
	until(b1, "the first bouncer's first pull", func(st *Status) bool { return st.LastPull != 0 })
	if rem := remediation(b1, "198.51.100.10"); rem != "ban" {
		t.Fatalf("the first bouncer answers 198.51.100.10 with %q; want ban", rem)
	}
	b1.Stop()

	lapi.push(lapiReply{http.StatusBadGateway, `upstream down`})
	b2, err := start(next(first), textPort(io.Discard), new(slog.LevelVar), newFakeTables(), b1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b2.Stop)
	until(b2, "the next bouncer's failed first pull", func(st *Status) bool { return st.LAPIErrors != 0 })
	return b2
}

// remediation is CrowdSec's remediation for a plain request from ip.
func remediation(b *Bouncer, ip string) string {
	acts, _ := b.CheckSPOA(context.Background(), netip.MustParseAddr(ip), spoa.Message{Name: "pfb-check"}, false, false)
	return actionMap(acts)["crowdsec.remediation"].String
}

// A settings change that keeps the LAPI connection (here, the captcha turned on) restarts the bouncer, and the new one answers
// the SPOA from the decisions the old one held until its own first pull replaces them, as the pf tables keep theirs (#4792).
func TestASettingsChangeKeepingTheLAPIConnectionKeepsTheSPOADecisions(t *testing.T) {
	b := handover(t, func(c Config) Config {
		c.CaptchaProvider, c.CaptchaSiteKey, c.CaptchaSecret = "turnstile", "site", "secret"
		c.CaptchaKeyFile = filepath.Join(t.TempDir(), "captcha.key")
		return c
	})
	for ip, want := range map[string]string{"198.51.100.10": "ban", "192.0.2.50": "captcha", "198.51.100.99": "bypass"} {
		if got := remediation(b, ip); got != want {
			t.Errorf("after a captcha-only change, with its own first pull failed, the bouncer answers %s with %q; want %q", ip, got, want)
		}
	}
}

// The LAPI's URL saved without its trailing slash is the same LAPI: the bouncer asks it at the same address (#4792).
func TestAnotherSpellingOfTheLAPIURLKeepsTheSPOADecisions(t *testing.T) {
	b := handover(t, func(c Config) Config { c.APIURL = strings.TrimSuffix(c.APIURL, "/"); return c })
	if got := remediation(b, "198.51.100.10"); got != "ban" {
		t.Errorf("after the LAPI URL lost its trailing slash, the bouncer answers 198.51.100.10 with %q; want ban", got)
	}
}

// A change of the LAPI connection (its URL or key) starts a bouncer that knows only what its new LAPI tells it (#4792).
func TestAChangeOfTheLAPIConnectionStartsWithNoSPOADecisions(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"key": func(c *Config) { c.APIKey = testKey + "-new" },
		"url": func(c *Config) { c.APIURL += "v2/" },
	} {
		t.Run(name, func(t *testing.T) {
			b := handover(t, func(c Config) Config { change(&c); return c })
			if got := remediation(b, "198.51.100.10"); got != "bypass" {
				t.Errorf("after a change of the LAPI %s, the bouncer answers 198.51.100.10 with %q; want bypass", name, got)
			}
		})
	}
}

// A settings change that turns the SPOA on or off starts the next bouncer too, with no decisions to take over from the old one or
// none to answer with (#4792).
func TestTurningTheSPOAOnOrOffStartsTheNextBouncer(t *testing.T) {
	for name, on := range map[string]bool{"on": true, "off": false} {
		t.Run(name, func(t *testing.T) {
			cfg := Config{APIURL: newStubLAPI(t).srv.URL + "/", APIKey: testKey, SPOA: !on}
			prev, err := start(cfg, textPort(io.Discard), new(slog.LevelVar), newFakeTables(), nil)
			if err != nil {
				t.Fatal(err)
			}
			prev.Stop()
			cfg.SPOA = on
			next, err := start(cfg, textPort(io.Discard), new(slog.LevelVar), newFakeTables(), prev)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(next.Stop)
			if acts, _ := next.CheckSPOA(context.Background(), netip.MustParseAddr("198.51.100.10"), spoa.Message{Name: "pfb-check"}, false, false); (len(acts) > 0) != on {
				t.Errorf("SPOA turned %s: the next bouncer answers %d actions", name, len(acts))
			}
		})
	}
}
