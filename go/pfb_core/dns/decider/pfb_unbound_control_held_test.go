package decider

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
)

// controlSettings is Core's settings with DNSBL Control on and the Group Policy list holding cidrs.
func controlSettings(cidrs ...string) (dns, policy map[string]any) {
	dns, policy = coretest.Settings()
	list := []any{}
	for _, cidr := range cidrs {
		list = append(list, map[string]any{"cidr": cidr})
	}
	dns["control"], dns["groupPolicy"], dns["groupPolicyBypassList"] = true, true, list
	return dns, policy
}

// controlFrontend opens the decider on a snapshot that blocks ads.example, with controlSettings, its control timers fired by hand.
func controlFrontend(t *testing.T, cidrs ...string) (*Frontend, *ctlTimers) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dnsbl.snapshot")
	writeBlocking(t, path, "ads.example")
	dns, policy := controlSettings(cidrs...)
	f, err := Open(Options{StatsDir: t.TempDir(), LogDir: t.TempDir(), Snapshot: path, DNS: dns, Policy: policy})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(f.Close)
	timers := &ctlTimers{}
	f.module.afterFunc = timers.afterFunc
	return f, timers
}

// Scenario (#4584): a timed bypass that ends gives its client back to the settings' Group Policy list.
// Given the list holds the client (or does not),
// When a timed AddBypass of that client ends,
// Then the client is bypassed as the list has it (or blocked).
func TestATimedBypassThatEndsLeavesTheClientToTheSettingsList(t *testing.T) {
	for _, c := range []struct {
		name    string
		list    []string
		blocked bool
	}{{"listed", []string{"127.0.0.1"}, false}, {"not listed", nil, true}} {
		t.Run(c.name, func(t *testing.T) {
			f, timers := controlFrontend(t, c.list...)
			if got := blockedBy(t, f, "ads.example"); got != c.blocked {
				t.Fatalf("before: blocked %t, want %t", got, c.blocked)
			}
			if applied, msg, err := f.Control("addbypass", "127.0.0.1", "60"); !applied || err != nil || blockedBy(t, f, "ads.example") {
				t.Fatalf("addbypass = (%t, %q, %v), want the client bypassed", applied, msg, err)
			}
			timers.fire(t, 0)
			if got := blockedBy(t, f, "ads.example"); got != c.blocked {
				t.Errorf("after the bypass ended: blocked %t, want %t", got, c.blocked)
			}
		})
	}
}

// Scenario (#4584): a decider that takes the held state runs each timed command to the end it was given, and one that ran out
// while no decider served has no effect.
// Given a timed disable and a timed bypass held, and their decider closed,
// When another decider takes what is held,
// Then its timers run for what is left of the times, or nothing is in effect when none is left.
func TestADeciderTakesATimedCommandForWhatIsLeftOfIt(t *testing.T) {
	for _, c := range []struct {
		name    string
		command []string
		timer   string
	}{{"disable", []string{"disable", "3600"}, sleepTimer}, {"bypass", []string{"addbypass", "127.0.0.1", "3600"}, bypassTimer + "127.0.0.1"}} {
		t.Run(c.name, func(t *testing.T) {
			var held Held
			dns, policy := controlSettings()
			first, _ := controlFrontend(t)
			first.Hold(&held, dns, policy)
			if applied, msg, err := first.Control(c.command...); !applied || err != nil {
				t.Fatalf("%v = (%t, %q, %v)", c.command, applied, msg, err)
			}
			first.Close()
			held.ends[c.timer] = held.ends[c.timer].Add(-time.Hour / 2) // half an hour passes

			second, timers := controlFrontend(t)
			second.Hold(&held, dns, policy)
			if blockedBy(t, second, "ads.example") {
				t.Error("the next decider blocks: the command is lost")
			}
			if list := timers.all(); len(list) != 1 || list[0].delay > time.Hour/2 {
				t.Fatalf("timers = %v, want one for the half hour left at most", list)
			}
			timers.fire(t, 0)
			if !blockedBy(t, second, "ads.example") {
				t.Error("after the end: not blocked")
			}

			if applied, msg, err := second.Control(c.command...); !applied || err != nil {
				t.Fatalf("%v again = (%t, %q, %v)", c.command, applied, msg, err)
			}
			second.Close()
			held.ends[c.timer] = time.Now() // the rest of the time passes
			third, timers := controlFrontend(t)
			third.Hold(&held, dns, policy)
			if !blockedBy(t, third, "ads.example") || len(timers.all()) != 0 {
				t.Errorf("a command that ran out is in effect: blocked %t, timers %v", blockedBy(t, third, "ads.example"), timers.all())
			}
		})
	}
}

// Scenario (#4584): while no decider serves, the time of a command runs all the same: once it is over the next timed one is accepted.
func TestATimedCommandHeldWithNoDeciderRunsOut(t *testing.T) {
	var held Held
	dns, policy := controlSettings()
	for _, command := range [][]string{{"disable", "60"}, {"addbypass", "10.0.0.5", "60"}} {
		if applied, msg, err := held.Control(dns, policy, command...); !applied || err != nil {
			t.Fatalf("%v = (%t, %q, %v)", command, applied, msg, err)
		}
		if applied, msg, _ := held.Control(dns, policy, command...); applied {
			t.Errorf("%v while the first runs = (true, %q), want it refused", command, msg)
		}
		for name := range held.ends {
			held.ends[name] = time.Now()
		}
		if applied, msg, err := held.Control(dns, policy, command...); !applied || err != nil {
			t.Errorf("%v after the first ran out = (%t, %q, %v), want it accepted", command, applied, msg, err)
		}
	}
}

// Scenario (#4584): a newer command for a client replaces the older one, so the older one's timer ends nothing.
// Given a timed bypass, then a bypass with no time for the same client,
// When the first one's timer fires,
// Then the client stays bypassed.
func TestTheTimerOfAReplacedBypassEndsNothing(t *testing.T) {
	f, timers := controlFrontend(t)
	f.Control("addbypass", "127.0.0.1", "60")
	f.Control("addbypass", "127.0.0.1")
	timers.fire(t, 0)
	if blockedBy(t, f, "ads.example") {
		t.Error("the replaced command's timer ended the newer bypass")
	}
}

// Scenario (#5678): a timed bypass that ends leaves a client that an earlier command with no time exempted as that command had it.
// Given a bypass with no time, then a timed one for the same client, and maybe another decider that took what is held,
// When the timer ends,
// Then the client stays bypassed, until a command takes the bypass off.
func TestATimedBypassThatEndsLeavesAnEarlierOneWithNoTime(t *testing.T) {
	for _, c := range []struct {
		name string
		next bool
	}{{"the same decider", false}, {"the next decider", true}} {
		t.Run(c.name, func(t *testing.T) {
			var held Held
			dns, policy := controlSettings()
			f, timers := controlFrontend(t)
			f.Hold(&held, dns, policy)
			for _, command := range [][]string{{"addbypass", "127.0.0.1"}, {"addbypass", "127.0.0.1", "60"}} {
				if applied, msg, err := f.Control(command...); !applied || err != nil {
					t.Fatalf("%v = (%t, %q, %v)", command, applied, msg, err)
				}
			}
			if c.next {
				f.Close()
				f, timers = controlFrontend(t)
				f.Hold(&held, dns, policy)
			}
			timers.fire(t, 0)
			if blockedBy(t, f, "ads.example") {
				t.Error("the timer ended the bypass with no time")
			}
			f.Close()
			f, _ = controlFrontend(t)
			f.Hold(&held, dns, policy)
			if blockedBy(t, f, "ads.example") {
				t.Error("the next decider does not have the bypass with no time")
			}
			f.Control("removebypass", "127.0.0.1")
			if !blockedBy(t, f, "ads.example") {
				t.Error("removebypass left the client bypassed")
			}
		})
	}
}
