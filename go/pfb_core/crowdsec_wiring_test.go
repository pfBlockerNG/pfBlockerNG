package main

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// crowdSecReply is the adapter's answer to a read with the crowdsec and maintenance projections given.
func crowdSecReply(t *testing.T, revision uint64, crowdsec map[string]any, enabled bool) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"version": 1, "revision": revision,
		"settings": map[string]any{"crowdsec": crowdsec, "maintenance": map[string]any{"enabled": enabled}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Core serves the bouncer's methods, and its own FilterReloaded without pfB-DNS (#4332), and SettingsChanged has it look at the
// bouncer's settings again: here, where pf is not there, a bouncer turned on is refused, and Core says so.
func TestCoreServesTheBouncersMethodsAndSettingsChangedReachesIt(t *testing.T) {
	if _, err := os.Stat("/dev/pf"); err == nil {
		t.Skip("pf is here: Core's real bouncer would empty and fill this host's own tables")
	}
	f := newFakeAdapter(t, crowdSecReply(t, 5, map[string]any{}, true))
	c := startCore(t, scratchDir(t), "--settings-backend-cmd", f.path)
	if got := c.post("CrowdSecStatus", `{}`); got.status != http.StatusOK || strings.TrimSpace(string(got.body)) != `{"running":false,"status":null}` {
		t.Fatalf("CrowdSecStatus = %d %s; want no bouncer running", got.status, got.body)
	}
	if got := c.post("FilterReloaded", `{}`); got.status != http.StatusOK || strings.TrimSpace(string(got.body)) != `{}` {
		t.Fatalf("FilterReloaded = %d %s; want {}", got.status, got.body)
	}

	f.reply(crowdSecReply(t, 6, map[string]any{"enabled": true, "lapiUrl": "https://lapi.test/", "apiKey": "s3cretBouncerKey-1"}, true))
	if got := c.post("SettingsChanged", `{}`); got.status != http.StatusOK {
		t.Fatalf("SettingsChanged = %d %s", got.status, got.body)
	}
	awaitRefusedBouncer(t, c)
	if strings.Contains(c.stderr.String(), "s3cretBouncerKey-1") {
		t.Fatalf("Core's log carries the key:\n%s", c.stderr.String())
	}
}

// The bouncer follows the settings Core holds, whoever had it read them (as pfB-DNS does, #4623): once a save has read what a restore
// stored, maintenance finds Core's revision current and sends no SettingsChanged.
func TestTheBouncerFollowsWhatASaveReads(t *testing.T) {
	if _, err := os.Stat("/dev/pf"); err == nil {
		t.Skip("pf is here: Core's real bouncer would empty and fill this host's own tables")
	}
	f := newFakeAdapter(t, crowdSecReply(t, 5, map[string]any{}, true))
	c := startCore(t, scratchDir(t), "--settings-backend-cmd", f.path)
	f.reply(crowdSecReply(t, 6, map[string]any{"enabled": true, "lapiUrl": "https://lapi.test/", "apiKey": "s3cretBouncerKey-1"}, true))
	wantError(t, c.post("SaveSettings", `{"requestId":"s1","changes":{"dns":{"decisionCacheMax":1}}}`), http.StatusBadRequest, codeInvalidArgument, "changes.dns.decisionCacheMax")
	awaitRefusedBouncer(t, c)
}

// awaitRefusedBouncer waits until Core says that the bouncer, turned on where pf is not there, could not start.
func awaitRefusedBouncer(t *testing.T, c *runningCore) {
	t.Helper()
	for deadline := time.Now().Add(watchdog); ; time.Sleep(10 * time.Millisecond) {
		log := c.stderr.String()
		if strings.Contains(log, "CrowdSec: the bouncer could not start") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("STUCK/ENVIRONMENT: the bouncer was not started within %v; Core's log:\n%s", watchdog, log)
		}
	}
}
