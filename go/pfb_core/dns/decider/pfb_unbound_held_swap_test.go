package decider

import (
	"testing"
	"time"
)

// Scenario (#4584): a command whose time has run out is not put on a new generation, also before its timer has fired.
// Given a timed disable or bypass whose time is over, its timer still to fire,
// When the decider takes changed settings,
// Then it blocks.
func TestACommandThatRanOutIsNotPutOnANewGeneration(t *testing.T) {
	for _, command := range [][]string{{"disable", "60"}, {"addbypass", "127.0.0.1", "60"}} {
		t.Run(command[0], func(t *testing.T) {
			f, _ := controlFrontend(t)
			if applied, msg, err := f.Control(command...); !applied || err != nil {
				t.Fatalf("%v = (%t, %q, %v)", command, applied, msg, err)
			}
			for name := range f.module.held.ends {
				f.module.held.ends[name] = time.Now()
			}
			if err := f.SetSettings(controlSettings()); err != nil {
				t.Fatal(err)
			}
			if !blockedBy(t, f, "ads.example") {
				t.Error("the command is in effect after its time")
			}
		})
	}
}

// Scenario (#4584): the Group Policy switch counts as a change of the list: the saved settings win over an older command.
// Given a client of the list whose bypass was removed by a command,
// When Group Policy is turned off and on again,
// Then the client is bypassed, as the list has it.
func TestTheGroupPolicySwitchGivesAClientBackToTheList(t *testing.T) {
	f, _ := controlFrontend(t, "127.0.0.1")
	if applied, msg, err := f.Control("removebypass", "127.0.0.1"); !applied || err != nil || !blockedBy(t, f, "ads.example") {
		t.Fatalf("removebypass = (%t, %q, %v), want the client blocked", applied, msg, err)
	}
	for _, on := range []bool{false, true} {
		dns, policy := controlSettings("127.0.0.1")
		dns["groupPolicy"] = on
		if err := f.SetSettings(dns, policy); err != nil {
			t.Fatal(err)
		}
		if got := blockedBy(t, f, "ads.example"); got == on {
			t.Errorf("Group Policy on %t: blocked %t, want %t", on, got, !on)
		}
	}
}

// Scenario (#4584): an Update between the end of a command's time and its timer does not keep the command in effect.
// Given a timed disable or bypass whose time is over, its timer still to fire,
// When the decider loads its snapshot again, which keeps what commands changed, and the timer then fires,
// Then it blocks.
func TestAReloadAsACommandRunsOutDoesNotKeepIt(t *testing.T) {
	for _, command := range [][]string{{"disable", "60"}, {"addbypass", "127.0.0.1", "60"}} {
		t.Run(command[0], func(t *testing.T) {
			f, timers := controlFrontend(t)
			if applied, msg, err := f.Control(command...); !applied || err != nil {
				t.Fatalf("%v = (%t, %q, %v)", command, applied, msg, err)
			}
			held := f.module.held
			for name := range held.ends { // the timer due now, in place of the one a minute away
				held.ends[name] = time.Now()
				f.module.controlAfter(name, held.ends[name], 0)
			}
			if err := f.Reload(nil); err != nil {
				t.Fatal(err)
			}
			timers.fire(t, 1)
			if !blockedBy(t, f, "ads.example") {
				t.Error("the command stays in effect after its time")
			}
		})
	}
}

// Scenario (#4850): a snapshot that loads but is not swapped in is not reported served.
// Given a decider that serves its snapshot,
// When it loads the file again while it closes, which refuses the swap,
// Then Reload says so, and the status does not call the snapshot served.
func TestASnapshotWhoseSwapIsRefusedIsNotReportedServed(t *testing.T) {
	f, _ := controlFrontend(t)
	if !f.DNSBL().SnapshotServed {
		t.Fatal("the snapshot loaded at the start is not reported served")
	}
	f.module.retired.Store(true)
	if err := f.Reload(nil); err == nil || f.DNSBL().SnapshotServed {
		t.Errorf("Reload = %v, served %t; want an error and not served", err, f.DNSBL().SnapshotServed)
	}
}
