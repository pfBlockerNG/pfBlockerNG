package update

import (
	"os"
	"path/filepath"
	"testing"
)

// Scenario Outline: a reboot that takes the database folder does not resolve the Custom List of a list set to Never again (issue #5857)
// GIVEN such a list with Enable Domain/AS that an Update resolved, whose AS has a new range, and a reboot
// WHEN any Update but a forced download of all feeds runs THEN the list put back stays;
// WHEN its text changed THEN the next Update that is no Reload resolves it.
func TestAResolvedCustomListOfANeverListStaysAfterAReboot(t *testing.T) {
	fx := newLoopFixture(t)
	fx.asns(t, "1")
	group := fx.group("ipv4")
	group["updateFrequency"], group["whoisConvert"], group["customList"] = "Never", true, "AS64500"
	fx.answer(t, "tok-A", true)
	reboot := func() {
		t.Helper()
		if err := os.RemoveAll(filepath.Join(fx.db, "original")); err != nil {
			t.Fatal(err)
		}
		mkdirs(t, filepath.Join(fx.db, "original"))
	}
	check := func(when, want string) {
		t.Helper()
		if got := fx.published(t, "original", "Abuse_custom_v4.parsed.ip"); got != want {
			t.Errorf("%s: the Custom List = %q, want %q", when, got, want)
		}
	}
	fx.mustRun(t, manual())
	check("the first Update", "93.184.230.1")
	fx.asns(t, "2")
	for when, req := range map[string]Request{"a plain Update": manual(), "an apply": {Trigger: "apply"}, "a Reload": reload(),
		"scheduled feeds": {Trigger: "manual", Scope: "both", Force: "download"}, "and parse": {Trigger: "manual", Scope: "both", Force: "both"}} {
		reboot()
		fx.mustRun(t, req)
		check(when+" after a reboot", "93.184.230.1")
		fx.mustRun(t, req)
		check(when+" again", "93.184.230.1")
	}
	reboot()
	group["customList"] = "AS64501"
	fx.answer(t, "tok-B", true)
	fx.mustRun(t, Request{Trigger: "apply"})
	check("a changed text after a reboot", "93.184.231.2")
	reboot()
	fx.asns(t, "3")
	fx.mustRun(t, Request{Trigger: "manual", Scope: "both", Force: "download", Reach: "feeds"})
	check("a forced download of all feeds", "93.184.231.3")
}
