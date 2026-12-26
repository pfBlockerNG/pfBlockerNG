package update

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Scenario Outline: the retry cap stops the download of a feed that has no saved download (issue #6055)
// GIVEN a retry cap of 1, and feeds that lost their saved download, with their lists or before they ever had one, whose sources are down
// WHEN an apply asks for them THEN both downloads fail, and a retry is asked for;
// WHEN the retry runs THEN no source is asked, nothing but the two failed downloads is listed, no marker is left and the lists stay;
// WHEN the sources are back and a manual Update runs THEN the lists are the new ones and no failure is left.
func TestTheRetryCapEndsAFeedWithoutItsDownloadBeforeItsParse(t *testing.T) {
	enabled := func(map[string]any) {}
	hold := func(group map[string]any) {
		for _, row := range group["entries"].([]any) {
			row.(map[string]any)["state"] = "hold"
		}
	}
	for name, tc := range map[string]struct {
		set   func(group map[string]any)
		added bool
	}{
		"lost": {enabled, false}, "lost, on Hold": {hold, false}, "just added": {enabled, true}, "just added, on Hold": {hold, true},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newLostListsFixture(t)
			fx.settings["ingest"]["skipFeedLimit"] = 1
			if tc.added {
				fx.configure(t, []string{"B"}, []string{"E"})
			}
			must(t, fx.loopFixture, manual(), 500, false)
			fx.configure(t, []string{"A", "B"}, []string{"D", "E"})
			for _, id := range []string{"feeds/ipv4", "feeds/dnsbl"} {
				tc.set(groupOf(fx.loopFixture, id))
			}
			fx.reply(t)
			if !tc.added {
				lose(t, filepath.Join(fx.db, "original", "A_v4.orig"), filepath.Join(fx.db, "dnsbl", "D.orig"))
			}
			fx.down("A", "D")
			before := fx.requestsFor("A") + fx.requestsFor("D")
			want := func(when string, requests int, marker bool) {
				t.Helper()
				t.Log(when)
				if got := fx.requestsFor("A") + fx.requestsFor("D") - before; got != requests {
					t.Errorf("%s: %d requests, want %d", when, got, requests)
				}
				wantOpen(t, fx.loopFixture, when, "feed/dnsbl:D download feed_fetch_failed 1000", "feed/ipv4:A_v4 download feed_fetch_failed 1000")
				for _, path := range []string{"original/A_v4.fail", "dnsbl/D.fail"} {
					if _, err := os.Stat(filepath.Join(fx.db, path)); (err == nil) != marker {
						t.Errorf("%s: %s stands: %t, want %t", when, path, err == nil, marker)
					}
				}
				if tc.added {
					fx.want(t, "ip-set/Abuse/ipv4", "93.184.217.1")
					return
				}
				fx.want(t, "ip-set/Abuse/ipv4", "93.184.216.1", "93.184.217.1")
				fx.want(t, dnsbl.FeedPrefix+"D", "ads.example")
			}
			must(t, fx.loopFixture, Request{Trigger: "apply"}, 1000, false)
			want("the apply", 2, true)
			must(t, fx.loopFixture, Request{Trigger: "retry"}, 2000, false)
			want("the retry", 2, false)

			fx.serve("A", "93.184.216.3\n")
			fx.serve("D", "new.example\n")
			must(t, fx.loopFixture, manual(), 3000, false)
			wantOpen(t, fx.loopFixture, "the sources are back")
			fx.want(t, "ip-set/Abuse/ipv4", "93.184.216.3", "93.184.217.1")
			fx.want(t, dnsbl.FeedPrefix+"D", "new.example")
		})
	}
}
