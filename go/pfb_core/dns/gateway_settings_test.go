package dns

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
)

// settingsFrontend is a decider that records the settings it is given, by their "name", and refuses those named unreadable.
type settingsFrontend struct {
	gatedCloseFrontend
	overlay
	given *[]string
}

func (f settingsFrontend) Hold(_ *decider.Held, dns, policy map[string]any) error {
	return f.SetSettings(dns, policy)
}
func (f settingsFrontend) DNSBL() *decider.DNSBLStatus { return nil }
func (f settingsFrontend) SetSettings(dns, _ map[string]any) error {
	name := dns["name"].(string)
	*f.given = append(*f.given, name)
	if strings.HasPrefix(name, "unreadable") {
		return errors.New(name)
	}
	return nil
}

func (settingsFrontend) Bypass() decider.Bypass { return decider.Bypass{Policies: []string{"its own"}} }

// Scenario (#5744): Given a decider that has the DNSBL Control state and answers nobody yet, When who is bypassed is asked for, Then it is
// asked: a look at the state itself would end what its timers are to end.
func TestADeciderThatDoesNotAnswerYetTellsWhomItBypasses(t *testing.T) {
	r := newApplyRig(t)
	r.g.settings = func() (map[string]any, map[string]any) { return map[string]any{"name": "new"}, map[string]any{} }
	var given []string
	r.g.hold(settingsFrontend{given: &given})
	if b, serves := r.g.Bypass(); !serves || !slices.Equal(b.Policies, []string{"its own"}) {
		t.Errorf("Bypass() = %+v, %t; want the decider's", b, serves)
	}
}

// Scenario (#4584): settings the decider has already are not given to it again, since taking them empties its decision cache
// (every Update tells them); what counts is what it was last given, not what its boot began with, and settings it refused do not count.
// Given a boot that began with the settings "old", and others saved before it served,
// When settings are told,
// Then the decider is given those that differ from the last it took, and after a refusal any.
func TestTheDeciderIsGivenOnlySettingsThatDifferFromItsOwn(t *testing.T) {
	for _, c := range []struct {
		name       string
		saved      string
		told, want []string
	}{
		{"unchanged", "new", []string{"new", "old", "old", "new"}, []string{"new", "old", "new"}},
		{"refused", "new", []string{"unreadable", "unreadable", "new"}, []string{"new", "unreadable", "unreadable", "new"}},
		{"refused as the boot ended", "unreadable", []string{"unreadable", "new", "new"}, []string{"unreadable", "unreadable", "new"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newApplyRig(t)
			var given []string
			settings := func(name string) (map[string]any, map[string]any) {
				return map[string]any{"name": name}, map[string]any{}
			}
			r.g.source = func() decider.Options {
				dns, policy := settings("old")
				return decider.Options{DNS: dns, Policy: policy}
			}
			r.g.settings = func() (map[string]any, map[string]any) { return settings(c.saved) }
			r.g.seams.open = func(decider.Options) (frontend, error) {
				return settingsFrontend{gatedCloseFrontend: gatedCloseFrontend{rig: r}, given: &given}, nil
			}
			r.g.Apply(testConfig(newFakeUpstream(t).addr))
			within(t, "serving", r.g.Serving)
			for _, name := range c.told {
				served, err := r.g.SetSettings(settings(name))
				if refused := name == "unreadable"; !served || (err != nil) != refused {
					t.Errorf("SetSettings(%s) = (%t, %v), want it served, and an error %t", name, served, err, refused)
				}
			}
			if !slices.Equal(given, c.want) {
				t.Errorf("the decider was given %v, want %v", given, c.want)
			}
		})
	}
}
