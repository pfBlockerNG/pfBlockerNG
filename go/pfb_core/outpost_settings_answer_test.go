package main

import (
	"net/http"
	"strconv"
	"testing"
	"time"
)

// Scenario (#4303): SettingsChanged answers at once (the owner's decision); the SPOA listener follows the settings after the
// answer. An Outpost slow to answer its listener requests (it stops or starts Unbound in Standalone) never holds the answer back.
func TestSettingsChangedAnswersAtOnceWhileTheOutpostIsSlowAndTheSPOAListenerFollowsAfter(t *testing.T) {
	first, second := "127.0.0.1:"+strconv.Itoa(freeDNSPort(t)), "127.0.0.1:"+strconv.Itoa(freeDNSPort(t))
	o := &fakeOutpost{t: t, spoa: first}
	c := startCore(t, scratchDir(t), "--jobs-fd", o.jobs())
	waitFor(t, func() bool { return spoaListen(t, c) == first })

	o.setSlow(5 * time.Second)
	o.setSPOA(second, "")
	started := time.Now()
	r := c.post("SettingsChanged", `{}`)
	took := time.Since(started)

	if r.status != http.StatusOK {
		t.Fatalf("SettingsChanged = %d %s", r.status, r.body)
	}
	if took > 2*time.Second {
		t.Fatalf("SettingsChanged answered after %s, while the Outpost takes 5s to answer: it waited for the SPOA listener", took)
	}
	waitFor(t, func() bool { return spoaListen(t, c) == second })
}
