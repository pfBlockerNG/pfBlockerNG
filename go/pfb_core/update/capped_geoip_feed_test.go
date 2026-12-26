package update

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Scenario: new country data reaches a GeoIP feed past the retry cap (issue #6055)
// GIVEN a retry cap of 1, and a GeoIP feed whose country file is missing, which a manual Update failed to read
// WHEN a scheduled Update comes to the feed without new country data THEN the check is completed, and nothing asks for a retry;
// WHEN new country data has the file, and a retry or a scheduled Update runs
// THEN the country is published, its failure closes and the marker of the new data is gone; a later check of the same data publishes nothing;
// WHEN the new data still lacks the file THEN each scheduled check is completed too, and the marker stays, so a later Update tries again.
func TestNewCountryDataReachesAGeoIPFeedPastTheRetryCap(t *testing.T) {
	named := Request{Trigger: "scheduled", Feeds: []string{"ipv4:GeoNL_v4"}}
	for name, req := range map[string]Request{"a retry": {Trigger: "retry"}, "a scheduled Update": named} {
		for _, given := range []string{"", ", with a list of before", ", on Hold", ", with a fail marker"} {
			t.Run(name+given, func(t *testing.T) {
				listed, state := given == ", with a list of before", "enabled"
				if given == ", on Hold" {
					state = "hold"
				}
				prev := loopNow
				t.Cleanup(func() { loopNow = prev })
				fx := newLoopFixture(t)
				country, marker := filepath.Join(fx.geoip, "cc", "NL_v4.txt"), filepath.Join(fx.db, "geoip.update")
				mkdirs(t, filepath.Join(fx.geoip, "cc"))
				fx.settings["ingest"]["skipFeedLimit"] = 1
				groups := fx.settings["feeds/ipv4"]
				groups["groups"] = append(groups["groups"].([]any), map[string]any{"name": "Geo", "action": "Deny_Inbound", "listClass": "deny", "updateFrequency": "01hour",
					"feeds": []any{map[string]any{"header": "GeoNL", "state": state, "format": "geoip", "url": "NL"}}})
				fx.reply(t)
				if listed {
					touch(t, country, "93.184.219.0/24\n")
					must(t, fx, manual(), 500, false)
					lose(t, country)
				}
				force := manual()
				force.Force = "download"
				must(t, fx, force, 1000, false)
				failed := openAt(t, fx)
				if len(failed) != 1 {
					t.Fatalf("open failures = %q, want the GeoIP feed's", failed)
				}
				loopNow = func() time.Time { return time.Unix(1500, 0) } // the day of the failure
				settles := func(when string) {
					t.Helper()
					res, err := fx.run(t, named)
					if err != nil || res.Outcomes["ipv4:GeoNL_v4"] != "retry-cap-reached" || res.Checked != nil {
						t.Errorf("%s: outcomes %v, checked %q, %v; want the check completed without an answer", when, res.Outcomes, res.Checked, err)
					}
					if _, err := os.Stat(filepath.Join(fx.db, "original", "GeoNL_v4.fail")); !os.IsNotExist(err) {
						t.Errorf("%s: the fail marker: %v, want none, as it asks for a retry", when, err)
					}
					wantOpen(t, fx, when, failed...)
				}
				if given == ", with a fail marker" {
					touch(t, filepath.Join(fx.db, "original", "GeoNL_v4.fail"), "")
				}
				settles("past the cap, without new data")

				touch(t, marker, "")
				must(t, fx, req, 2000, false)
				for _, when := range []string{"new data without the country", "the same data again"} {
					settles(when)
					if _, err := os.Stat(marker); err != nil {
						t.Errorf("%s: its marker: %v, want it kept", when, err)
					}
				}
				touch(t, country, "93.184.220.0/24\n")
				must(t, fx, req, 3000, false)
				if got := storeMembers(t, fx.storeOf(), "ip-set/Geo/ipv4"); len(got) != 1 || got[0] != "93.184.220.0/24" {
					t.Errorf("the set = %q, want the new data", got)
				}
				wantOpen(t, fx, "after the new data")
				if _, err := os.Stat(marker); !os.IsNotExist(err) {
					t.Errorf("the marker of the used data: %v, want none", err)
				}
				before := generation(t, fx.storeOf(), "ip-set/Geo/ipv4").Generation
				if res, err := fx.run(t, named); err != nil || res.Outcomes["ipv4:GeoNL_v4"] != "success" {
					t.Errorf("a check of the same data: %v, %v; want a success", res.Outcomes, err)
				}
				if after := generation(t, fx.storeOf(), "ip-set/Geo/ipv4").Generation; after != before {
					t.Errorf("a check of the same data published the set again: generation %d, want %d", after, before)
				}
			})
		}
	}
}
