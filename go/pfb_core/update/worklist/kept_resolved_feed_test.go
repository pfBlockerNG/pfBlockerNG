package worklist

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// Scenario Outline: a whois or asn feed set to Never or on Hold is resolved once (issue #5857)
// GIVEN such a feed that an Update resolved once, whose answer changed
// WHEN any Update but a forced download of all feeds runs THEN the list holds the first answer, also after a Reload and a changed setting;
// WHEN a forced download of all feeds runs THEN it holds the new one.
func TestOnlyForcingAllFeedsResolvesAKeptFeedAgain(t *testing.T) {
	t.Parallel()
	for name, keep := range keptBy {
		for _, format := range []string{"whois", "asn"} {
			for _, force := range []string{"download", "both"} {
				t.Run(name+", "+format+", "+force, func(t *testing.T) {
					t.Parallel()
					f := newFixture(t, map[string]string{"whois": "feed.example", "asn": "AS64500 Example"}[format])
					keep(f)
					f.row()["format"] = format
					for _, suffix := range []string{".orig", ".orig.xxhash128", ".parsed.ip"} {
						if err := os.Remove(f.path(suffix)); err != nil {
							t.Fatal(err)
						}
					}
					db := filepath.Join(t.TempDir(), "asn.mmdb")
					f.stage.Fetcher.ASNDB = db
					asked := 0
					answer := func(address string) {
						geoiptest.WriteASN(t, db, address+","+address+",AS64500,Example,example.net\n")
						f.stage.Fetcher.Lookup = func(context.Context, string, string) ([]netip.Addr, error) {
							asked++
							return []netip.Addr{netip.MustParseAddr(address)}, nil
						}
					}
					answer("93.184.216.1")
					f.update(t, Input{Trigger: "manual", Scope: "ip", Force: "none"})
					f.wantList(t, "the first Update", "93.184.216.1\n")

					answer("93.184.216.2")
					asked = 0
					for _, suppression := range []bool{false, true} { // a setting the parse reads
						f.stage.Config.Suppression = suppression
						for when, in := range quiet {
							f.update(t, in)
							f.wantList(t, when, "93.184.216.1\n")
							in.PendingFeeds = []string{"ipv4:A_v4"}
							f.update(t, in)
							f.wantList(t, when+", pending", "93.184.216.1\n")
						}
					}
					if asked != 0 {
						t.Errorf("expected no lookup, actual %d", asked)
					}
					f.update(t, allFeeds("ip", force))
					f.wantList(t, "the forced download", "93.184.216.2\n")
				})
			}
		}
	}
}

// WHEN a list that has a schedule has a whois feed THEN a plain Update resolves it again, as before.
func TestAPlainUpdateResolvesAScheduledFeedAgain(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "feed.example")
	f.row()["format"] = "whois"
	f.stage.Fetcher.Lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.2")}, nil
	}
	f.update(t, Input{Trigger: "manual", Scope: "ip", Force: "none"})
	f.wantList(t, "a plain Update", "93.184.216.2\n")
}
