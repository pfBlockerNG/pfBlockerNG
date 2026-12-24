package worklist

import (
	"context"
	"net/netip"
	"os"
	"testing"
)

// Scenario Outline: a Reload fetches nothing for a feed that keeps its list (issue #5857)
// GIVEN a feed set to Never or on Hold that has its list but no saved download, with or without the value of its credential
// WHEN a Reload runs THEN no source is asked, nothing is reported and the list stays;
// GIVEN such a feed without a list WHEN a Reload runs THEN it is fetched, as before.
func TestAReloadFetchesNothingForAKeptFeed(t *testing.T) {
	t.Parallel()
	for name, keep := range keptBy {
		for _, c := range []struct{ format, source, fetched string }{
			{"auto", "", "5.6.7.8\n"}, {"whois", "feed.example", "93.184.216.2\n"}, {"asn", "AS64500 Example", "93.184.216.2\n"},
		} {
			for _, scope := range []string{"ip", "both"} {
				t.Run(name+", "+c.format+", "+scope, func(t *testing.T) {
					t.Parallel()
					f, hits, _ := keptFixture(t, keep)
					if f.row()["format"] = c.format; c.source != "" {
						f.setURL(c.source)
					}
					csv := f.path(".asn.csv")
					writeFile(t, csv, "93.184.216.2,93.184.216.2,AS64500,Example,example.net\n")
					f.stage.Fetcher.ASNCSV = csv
					f.stage.Fetcher.Lookup = func(context.Context, string, string) ([]netip.Addr, error) {
						hits.Add(1)
						return []netip.Addr{netip.MustParseAddr("93.184.216.2")}, nil
					}
					for _, suffix := range []string{".orig", ".orig.xxhash128"} {
						if err := os.Remove(f.path(suffix)); err != nil {
							t.Fatal(err)
						}
					}
					reload := Input{Trigger: "manual", Scope: scope, Force: "parse"}
					if _, results := f.update(t, reload); len(results) != 1 || results[0].Disposition != "held" || hits.Load() != 0 {
						t.Errorf("expected the feed held and no request, actual %+v after %d", results, hits.Load())
					}
					f.wantList(t, "the Reload", "1.2.3.4\n")

					if err := os.Remove(f.path(".parsed.ip")); err != nil {
						t.Fatal(err)
					}
					f.update(t, reload)
					f.wantList(t, "the Reload without a list", c.fetched)
				})
			}
		}
	}
}

// Scenario Outline: a kept feed whose credential has no value is not reported by an Update that asks its source nothing (issue #5857)
// GIVEN a feed set to Never or on Hold that has its list, with or without its saved download, and a credential without a value
// WHEN any Update but a forced download of all feeds runs THEN the feed is not stopped, waits for nothing and keeps its list.
func TestAKeptFeedsMissingCredentialIsReportedOnlyByForcingAllFeeds(t *testing.T) {
	t.Parallel()
	for name, keep := range keptBy {
		for when, in := range quiet {
			for _, saved := range []bool{true, false} {
				t.Run(name+", "+when+map[bool]string{false: ", no saved download"}[saved], func(t *testing.T) {
					t.Parallel()
					in := in // the subtests of one Update run side by side
					f, hits, _ := keptFixture(t, keep)
					if !saved {
						if err := os.Remove(f.path(".orig")); err != nil {
							t.Fatal(err)
						}
					}
					plan := build(t, f.withSet(in, ""))
					for _, item := range plan.Items {
						if item.Stopped != "" {
							t.Errorf("expected nothing reported, actual %q", item.Stopped)
							continue
						}
						if r := f.stage.Run(t.Context(), item.Feed, item.Change); r.Disposition == "failed" {
							t.Errorf("expected the feed not to fail, actual %+v", r)
						}
					}
					if hits.Load() != 0 || len(plan.PendingFeeds) != 0 {
						t.Errorf("expected no request and nothing pending, actual %d and %q", hits.Load(), plan.PendingFeeds)
					}
					f.wantList(t, when, "1.2.3.4\n")
				})
			}
		}
	}
}
