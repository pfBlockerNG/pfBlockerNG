package decider

import (
	"path/filepath"
	"runtime"
	"testing"
	"time"
	"weak"
)

// Scenario (#4584): a newer disable with no time replaces a timed one, its timer included, also after an enable in between.
// Given a timed disable, sent while a decider serves or while none does, and then a disable with no time,
// When the first one's time is over,
// Then the DNSBL stays off, and a timed disable is accepted again.
func TestADisableWithNoTimeReplacesATimedOne(t *testing.T) {
	for _, serving := range []bool{true, false} {
		for _, between := range [][]string{nil, {"enable"}} {
			name := "serving"
			if !serving {
				name = "not serving"
			}
			if between != nil {
				name += ", enabled in between"
			}
			t.Run(name, func(t *testing.T) {
				var held Held
				dns, policy := controlSettings()
				f, timers := controlFrontend(t)
				control := func(command ...string) (bool, string, error) { return held.Control(dns, policy, command...) }
				if serving {
					f.Hold(&held, dns, policy)
					control = f.Control
				}
				for _, command := range [][]string{{"disable", "60"}, between, {"disable"}} {
					if command == nil {
						continue
					}
					if applied, msg, err := control(command...); !applied || err != nil {
						t.Fatalf("%v = (%t, %q, %v)", command, applied, msg, err)
					}
				}
				if serving {
					timers.fire(t, 0)
				} else {
					for name := range held.ends {
						held.ends[name] = time.Now()
					}
					f.Hold(&held, dns, policy)
				}
				if blockedBy(t, f, "ads.example") {
					t.Error("the replaced command's time ended the newer disable")
				}
				if applied, msg, err := f.Control("disable", "60"); !applied || err != nil {
					t.Errorf("a timed disable after it = (%t, %q, %v), want it accepted", applied, msg, err)
				}
			})
		}
	}
}

// Scenario (#4584): the settings end what is held also while pfB-DNS serves without the DNSBL module.
// Given a disable and a bypass held, and a decider without the module,
// When that decider is given DNSBL Control off and then on again, and the next decider has the module,
// Then the next decider blocks.
func TestControlOffClearsWhatIsHeldWhileTheModuleIsOff(t *testing.T) {
	for _, command := range [][]string{{"disable"}, {"addbypass", "127.0.0.1"}} {
		t.Run(command[0], func(t *testing.T) {
			var held Held
			dns, policy := controlSettings()
			if applied, msg, err := held.Control(dns, policy, command...); !applied || err != nil {
				t.Fatalf("%v = (%t, %q, %v)", command, applied, msg, err)
			}
			bare, err := Open(Options{LogDir: t.TempDir(), NoModule: true})
			if err != nil {
				t.Fatal(err)
			}
			defer bare.Close()
			bare.Hold(&held, dns, policy)
			off, offPolicy := controlSettings()
			off["control"] = false
			for _, set := range []map[string]any{off, dns} {
				if err := bare.SetSettings(set, offPolicy); err != nil {
					t.Fatal(err)
				}
			}
			f, _ := controlFrontend(t)
			f.Hold(&held, dns, policy)
			if !blockedBy(t, f, "ads.example") {
				t.Error("the command is in effect after DNSBL Control was turned off")
			}
		})
	}
}

// Scenario (#4584): the timer of a closed decider that fires all the same ends nothing: the command is the next decider's.
func TestTheTimerOfAClosedDeciderEndsNothing(t *testing.T) {
	for _, command := range [][]string{{"disable", "60"}, {"addbypass", "127.0.0.1", "60"}} {
		t.Run(command[0], func(t *testing.T) {
			var held Held
			dns, policy := controlSettings()
			f, timers := controlFrontend(t)
			f.Hold(&held, dns, policy)
			if applied, msg, err := f.Control(command...); !applied || err != nil {
				t.Fatalf("%v = (%t, %q, %v)", command, applied, msg, err)
			}
			f.Close()
			timers.fire(t, 0)
			if len(held.ends) != 1 {
				t.Error("the closed decider's timer ended the command held for the next one")
			}
		})
	}
}

// Scenario (#4584): a closed decider's lists leave memory, whatever time a command has left.
// Given a command timed for an hour, and its decider closed,
// When memory is collected,
// Then that decider is gone.
func TestAClosedDeciderIsNotKeptByATimedCommand(t *testing.T) {
	gone := func() weak.Pointer[pfbUnbound] {
		path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
		writeBlocking(t, path, "ads.example")
		dns, policy := controlSettings()
		f, err := Open(Options{StatsDir: t.TempDir(), LogDir: t.TempDir(), Snapshot: path, DNS: dns, Policy: policy})
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		for _, command := range [][]string{{"disable", "3600"}, {"addbypass", "127.0.0.1", "3600"}} {
			if applied, msg, err := f.Control(command...); !applied || err != nil {
				t.Fatalf("%v = (%t, %q, %v)", command, applied, msg, err)
			}
		}
		return weak.Make(f.module)
	}()
	for end := time.Now().Add(10 * time.Second); gone.Value() != nil; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the closed decider is still in memory")
		}
		runtime.GC()
	}
}
