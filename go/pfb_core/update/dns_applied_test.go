package update

import (
	"reflect"
	"testing"
)

// Scenario (#6100): what pfB-DNS serves of the settings that wait is what the last Update started with.
//
// GIVEN no Update has run
// THEN there is no record: the settings that Core holds count
// WHEN an Update runs, and the bypass list and the Zero Trust Mode are saved while it does
// THEN the record holds the settings of its start
// AND WHEN an Update of the IP scope runs
// THEN the record stays, for it applies no DNS setting
// AND WHEN one of the DNSBL scope runs
// THEN the record holds the change.
func TestAnUpdateRecordsTheDNSSettingsItStartedWith(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.settings["dns"]["groupPolicy"], fx.settings["dns"]["groupPolicyBypassList"] = true, []any{map[string]any{"cidr": "192.0.2.1"}}
	fx.settings["pfbdns"] = map[string]any{"ztaMode": "tag", "ztaInterfaces": "lan", "ztaExempt": "Cameras"}
	fx.reply(t)
	want := func(when, client, mode string, dnsbl bool) {
		t.Helper()
		got := DNSApplied(fx.state)
		if !reflect.DeepEqual(got, map[string]map[string]any{
			"dns":          {"groupPolicy": true, "groupPolicyBypassList": []any{map[string]any{"cidr": client}}},
			"policy/dnsbl": {"enabled": dnsbl},
			"pfbdns":       {"ztaMode": mode, "ztaInterfaces": "lan", "ztaExempt": "Cameras"},
		}) {
			t.Errorf("%s: the record holds %v", when, got)
		}
	}
	if got := DNSApplied(fx.state); got != nil {
		t.Errorf("before any Update the record holds %v", got)
	}

	on := fx.settings["policy/dnsbl"]["enabled"] == true
	changed := false
	fx.atStage("work-list", func() {
		if changed {
			return
		}
		changed = true
		fx.settings["dns"]["groupPolicyBypassList"] = []any{map[string]any{"cidr": "192.0.2.2"}}
		fx.settings["pfbdns"]["ztaMode"], fx.settings["policy/dnsbl"]["enabled"] = "enforce", !on
		fx.reply(t)
	})
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	want("after the Update", "192.0.2.1", "tag", on)

	ip, dnsbl := manual(), manual()
	ip.Scope, dnsbl.Scope = "ip", "dnsbl"
	if _, err := fx.run(t, ip); err != nil {
		t.Fatal(err)
	}
	want("after an IP Update", "192.0.2.1", "tag", on)
	if _, err := fx.run(t, dnsbl); err != nil {
		t.Fatal(err)
	}
	want("after a DNSBL Update", "192.0.2.2", "enforce", !on)
}

// Scenario (#6100): the Update that turns pfBlockerNG off builds nothing, and its settings count as applied all the same.
func TestTheApplyOfASwitchedOffPackageRecordsTheDNSSettings(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.settings["pfbdns"] = map[string]any{"ztaMode": "monitor", "ztaInterfaces": "lan"}
	switchedOff(t, fx)
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if got := DNSApplied(fx.state)["pfbdns"]["ztaMode"]; got != "monitor" {
		t.Errorf("the recorded Mode is %v, want monitor", got)
	}
}
