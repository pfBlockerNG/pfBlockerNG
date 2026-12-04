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

	release := o.holdAnswers()
	o.setSPOA(second, "")
	var r reply
	select {
	case r = <-c.postAsync("SettingsChanged", `{}`):
	case <-time.After(30 * time.Second):
		t.Fatal("SettingsChanged did not answer within the 30s watchdog while the Outpost held its answer: it waits for the SPOA listener")
	}

	if r.status != http.StatusOK {
		t.Fatalf("SettingsChanged = %d %s", r.status, r.body)
	}
	if got := spoaListen(t, c); got != first {
		t.Errorf("the SPOA listener is %s while the Outpost holds its answer, want %s still", got, first)
	}
	release()
	waitFor(t, func() bool { return spoaListen(t, c) == second })
}
