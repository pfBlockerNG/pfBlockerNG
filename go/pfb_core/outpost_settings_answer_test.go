package main

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
)

// Scenario (#4303): SettingsChanged answers at once (the owner's decision); the SPOA listener follows the settings after the
// answer. An Outpost slow to answer its listener requests (it stops or starts Unbound in Standalone) never holds the answer back.
func TestSettingsChangedAnswersAtOnceWhileTheOutpostIsSlowAndTheSPOAListenerFollowsAfter(t *testing.T) {
	first, second := "127.0.0.1:"+strconv.Itoa(freeport.Get(t)), "127.0.0.1:"+strconv.Itoa(freeport.Get(t))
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

// Scenario (#4454): the SPOA listener follows the settings Core holds, whoever read them. A change that reaches Core by another
// way than SettingsChanged (here a save; on the appliance also the maintenance lane's read or the one before an Update, after a
// SettingsChanged that failed) has Core ask the Outpost for the listener again: the next notice finds equal revisions and skips it.
func TestTheSPOAListenerFollowsASettingsChangeNoSettingsChangedBrought(t *testing.T) {
	first, second := "127.0.0.1:"+strconv.Itoa(freeport.Get(t)), "127.0.0.1:"+strconv.Itoa(freeport.Get(t))
	o := &fakeOutpost{t: t, spoa: first}
	c := startCore(t, scratchDir(t), "--jobs-fd", o.jobs())
	waitFor(t, func() bool { return spoaListen(t, c) == first })

	o.setSPOA(second, "")
	if r := c.post("InitializeSettings", `{"requestId":"i","settings":{"dns":{"idnMode":"on"}}}`); r.status != http.StatusOK {
		t.Fatalf("InitializeSettings = %d %s", r.status, r.body)
	}
	waitFor(t, func() bool { return spoaListen(t, c) == second })
}
