package decider

import "testing"

// Scenario (#4459 review): a command Core's API sends that the decider refuses changes nothing, since the API reports the refusal
// as not applied. (The legacy DNS-TXT channel keeps Python's behaviour, pinned by the oracle scenarios.)
// Given a disable timer still running after a manual enable,
// When a second timed disable is refused (previous call still in progress), or a disable or an addbypass names an out-of-range
// lifetime,
// Then blocking stays on and Group Policy stays as it was.
func TestAControlCommandTheAPIRefusesChangesNothing(t *testing.T) {
	t.Run("disable while the timer runs", func(t *testing.T) {
		m, _ := ctlModule(t)
		f := &Frontend{module: m}
		f.Control("disable", "30")
		f.Control("enable")
		applied, msg, err := f.Control("disable", "40")
		if err != nil {
			t.Fatal(err)
		}
		ctlWantResult(t, "second disable", applied, msg, false, "Python_control: DNSBL disabled: Previous call still in progress")
		if !ctlBlacklist(m) {
			t.Errorf("python_blacklist = false after a refused disable, want true")
		}
	})
	t.Run("disable out of range", func(t *testing.T) {
		m, _ := ctlModule(t)
		applied, _, err := (&Frontend{module: m}).Control("disable", "0")
		if err != nil || applied || !ctlBlacklist(m) {
			t.Errorf("(applied, err, python_blacklist) = (%v, %v, %v) after disable 0, want (false, nil, true)", applied, err, ctlBlacklist(m))
		}
	})
	t.Run("addbypass out of range", func(t *testing.T) {
		m, _ := ctlModule(t)
		gate := ctlGate(m)
		applied, _, err := (&Frontend{module: m}).Control("addbypass", "10.0.0.5", "0")
		if err != nil || applied || ctlGate(m) != gate || len(ctlEntries(m)) != 0 {
			t.Errorf("(applied, err, gpListDB gate, entries) = (%v, %v, %v, %v) after addbypass with lifetime 0, want (false, nil, %v, [])",
				applied, err, ctlGate(m), ctlEntries(m), gate)
		}
	})
}
