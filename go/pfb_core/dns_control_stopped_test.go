package main

import (
	"path/filepath"
	"testing"
)

// Scenario (#4584): a timed disable sent before pfB-DNS serves ends by itself once it does.
func TestATimedDisableSentBeforePfbDNSServesEnds(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCoreOff(t, dir, controlOn(map[string]any{"pfbDnsEnabled": false}), nil)
	h.reconfigure()
	h.commands("false", []controlCommand{{"DNSBLDisable", `,"seconds":1`}})
	h.saves(controlOn(nil)) // turns pfB-DNS on
	h.addr = lastListener(t, h.runningCore)
	waitFor(t, func() bool { return h.blocked("blocked-a.example") })
}

// Scenario (#4584): a command sent after pfB-DNS has stopped serving is held like one sent before it first serves.
// Given pfB-DNS that served and was then turned off,
// When a disable is sent and pfB-DNS is turned on again,
// Then it is accepted as not live, and the first query is not blocked.
func TestAControlCommandSentAfterPfbDNSStoppedIsHeld(t *testing.T) {
	dir := scratchDir(t)
	writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked-a.example"))
	h := startDNSCore(t, dir, controlOn(nil))
	h.reconfigure()
	if !h.blocked("blocked-a.example") {
		t.Fatal("before: blocked-a.example is not blocked")
	}
	h.saves(controlOn(map[string]any{"pfbDnsEnabled": false}))
	h.commands("false", []controlCommand{{"DNSBLDisable", ``}})
	h.saves(controlOn(nil))
	h.addr = lastListener(t, h.runningCore)
	if h.blocked("blocked-a.example") {
		t.Error("the first query after the restart was blocked: the command was lost")
	}
}
