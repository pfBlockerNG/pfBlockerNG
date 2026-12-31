package update

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Scenario Outline: a loss of the database folder has a feed set to Never or on Hold downloaded once more (issue #6055)
// GIVEN such feeds that an Update downloaded, and a loss of the folder with their saved downloads
// WHEN an Update runs while their sources are down THEN the lists put back stay, and the failed downloads are listed;
// WHEN the sources are back, with new content, and an Update of the same kind runs THEN the new lists are there and no failure is left;
// WHEN the sources change again THEN no Update but a forced download of all feeds follows them;
// WHEN that one fails THEN the lists stay, and no retry is asked for.
func TestAFeedDownloadedOnceIsDownloadedOnceMoreAfterItsFolderWasLost(t *testing.T) {
	t.Parallel()
	manualWith := func(force string) Request { return Request{Trigger: "manual", Scope: "both", Force: force} }
	updates := map[string]Request{"an Update": manual(), "an apply": {Trigger: "apply"}, "a Reload": manualWith("parse"),
		"a forced download": manualWith("download")}
	for name, set := range map[string]func(group map[string]any){
		"Never": func(group map[string]any) { group["updateFrequency"] = "Never" },
		"Hold": func(group map[string]any) {
			for _, row := range group["feeds"].([]any) {
				row.(map[string]any)["state"] = "hold"
			}
		},
	} {
		for when, req := range updates {
			t.Run(name+", "+when, func(t *testing.T) {
				fx := newLostListsFixture(t)
				fx.update(t, manual())
				for _, id := range []string{"feeds/ipv4", "feeds/dnsbl"} {
					set(groupOf(fx.loopFixture, id))
				}
				fx.reply(t)
				lists := func(when, a, d string) {
					t.Helper()
					t.Log(when)
					fx.want(t, "ip-set/Abuse/ipv4", a, "93.184.217.1")
					fx.want(t, dnsbl.FeedPrefix+"D", d)
				}
				fx.reboot(t)
				fx.down("A", "D")
				fx.update(t, req)
				lists("the sources are down", "93.184.216.1", "ads.example")
				if open := openAt(t, fx.loopFixture); len(open) != 2 {
					t.Errorf("open failures = %q, want the downloads of A and D", open)
				}

				fx.serve("A", "93.184.216.3\n")
				fx.serve("D", "new.example\n")
				fx.update(t, req)
				lists("the sources are back", "93.184.216.3", "new.example")
				wantOpen(t, fx.loopFixture, "the sources are back")

				fx.serve("A", "93.184.216.4\n")
				fx.serve("D", "newer.example\n")
				for when, req := range updates {
					fx.update(t, req)
					lists(when+" after it", "93.184.216.3", "new.example")
				}
				fx.update(t, Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4", "dnsbl:D"}})
				lists("a scheduled check after it", "93.184.216.3", "new.example")

				all := manualWith("download")
				all.Reach = "feeds"
				fx.down("A", "D")
				fx.update(t, all)
				lists("a failed forced download of all feeds", "93.184.216.3", "new.example")
				for _, marker := range []string{"original/A_v4.fail", "dnsbl/D.fail"} {
					if _, err := os.Stat(fx.file(filepath.Split(marker))); !os.IsNotExist(err) {
						t.Errorf("%s: %v, want none, as it asks for a retry", marker, err)
					}
				}
				fx.serve("A", "93.184.216.4\n")
				fx.serve("D", "newer.example\n")
				fx.update(t, all)
				lists("a forced download of all feeds", "93.184.216.4", "newer.example")
			})
		}
	}
}
