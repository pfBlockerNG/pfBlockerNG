package decider

import "testing"

// Scenario (#4584): settings saved during a boot without the DNSBL module end what is held when that decider takes it.
// Given a disable held, and DNSBL Control then turned off,
// When a decider without the module takes the held state,
// Then nothing is held any more.
func TestADeciderWithoutTheModuleTakesTheHeldStateUnderTheSettings(t *testing.T) {
	var held Held
	dns, policy := controlSettings()
	if applied, msg, err := held.Control(dns, policy, "disable"); !applied || err != nil {
		t.Fatalf("disable = (%t, %q, %v)", applied, msg, err)
	}
	f, err := Open(Options{LogDir: t.TempDir(), NoModule: true})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dns["control"] = false
	if err := f.Hold(&held, dns, policy); err != nil || held.disabled {
		t.Errorf("Hold = %v, still disabled %t, want the disable gone", err, held.disabled)
	}
}

// Scenario (#4584): a decider given settings that do not read as it takes the held state says so, for its caller to give it others.
func TestHoldReportsSettingsItCannotRead(t *testing.T) {
	f, _ := controlFrontend(t)
	if err := f.Hold(&Held{}, nil, nil); err == nil {
		t.Error("Hold of no settings = nil, want an error")
	}
}
