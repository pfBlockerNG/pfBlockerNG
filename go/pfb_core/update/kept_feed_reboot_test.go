package update

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Scenario Outline: a reboot that takes the database folder does not download a feed set to Never or on Hold again (issue #5857)
// GIVEN such feeds that an Update downloaded, whose sources have new content, and a reboot
// WHEN any Update but a forced download of all feeds runs, a Reload and a forced download of the scheduled feeds too, also after a setting that the parse reads changed or a list script was set
// THEN the lists put back stay whole;
// WHEN a forced download of all feeds fails THEN they stay, no retry is asked for, and the next one that works brings the new lists.
func TestAFeedDownloadedOnceStaysAsItWasAfterAReboot(t *testing.T) {
	for name, set := range map[string]func(group map[string]any){
		"Never": func(group map[string]any) { group["updateFrequency"] = "Never" },
		"Hold": func(group map[string]any) {
			for _, row := range group["feeds"].([]any) {
				row.(map[string]any)["state"] = "hold"
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newLostListsFixture(t)
			scripts := filepath.Join(fx.root, "scripts")
			mkdirs(t, scripts)
			script(t, filepath.Join(scripts, "ip_pre_x.sh"), "exit 0")
			fx.scriptDirs = []string{scripts}
			fx.update(t, manual())
			for _, id := range []string{"feeds/ipv4", "feeds/dnsbl"} {
				set(groupOf(fx.loopFixture, id))
			}
			fx.reply(t)
			fx.reboot(t)
			fx.serve("A", "93.184.216.3\n")
			fx.serve("D", "new.example\n")
			same := func(when string) {
				t.Helper()
				if got := storeMembers(t, fx.storeOf(), "ip-set/Abuse/ipv4"); len(got) != 2 || got[0] != "93.184.216.1" || got[1] != "93.184.217.1" {
					t.Errorf("%s: the IPv4 set = %q, want 93.184.216.1 and 93.184.217.1", when, got)
				}
				if got := storeMembers(t, fx.storeOf(), dnsbl.FeedPrefix+"D"); len(got) != 1 || got[0] != "ads.example" {
					t.Errorf("%s: the DNSBL feed = %q, want ads.example", when, got)
				}
			}
			fx.update(t, manual())
			same("the first Update after the reboot")
			fx.update(t, manual())
			same("the second one")
			fx.update(t, Request{Trigger: "apply"})
			same("an apply")
			fx.reboot(t)
			fx.update(t, Request{Trigger: "manual", Scope: "both", Force: "parse"})
			same("a Reload after another reboot")
			for _, force := range []string{"download", "both"} {
				fx.reboot(t)
				fx.update(t, Request{Trigger: "manual", Scope: "both", Force: force})
				same("a force " + force + " after another reboot")
			}
			fx.settings["ingest"]["suppression"] = true
			groupOf(fx.loopFixture, "feeds/ipv4")["preScript"] = "ip_pre_x.sh"
			fx.reply(t)
			fx.update(t, manual())
			same("an Update after a changed setting and a new script")

			fx.reboot(t)
			fx.down("A", "B", "D", "E")
			fx.update(t, Request{Trigger: "manual", Scope: "both", Force: "download", Reach: "feeds"})
			same("a failed forced download of all feeds")
			for _, marker := range []string{"original/A_v4.fail", "dnsbl/D.fail"} {
				if _, err := os.Stat(filepath.Join(fx.db, marker)); !os.IsNotExist(err) {
					t.Errorf("%s: %v, want none, as it asks for a retry", marker, err)
				}
			}
			groupOf(fx.loopFixture, "feeds/ipv4")["preScript"] = ""
			fx.reply(t)
			fx.serve("A", "93.184.216.3\n")
			fx.serve("B", "93.184.217.1\n")
			fx.serve("D", "new.example\n")
			fx.serve("E", "more.example\n")
			fx.update(t, Request{Trigger: "manual", Scope: "both", Force: "download", Reach: "feeds"})
			fx.want(t, "ip-set/Abuse/ipv4", "93.184.216.3", "93.184.217.1")
			fx.want(t, dnsbl.FeedPrefix+"D", "new.example")
		})
	}
}
