package update

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// GIVEN a Custom Source on No AAAA in one group and on Deny in another WHEN the set is built
// THEN the manifest names each use, and only the use on Deny makes the source one that denies.
func TestAnUpdatePublishesTheSourcesOnNoAAAA(t *testing.T) {
	t.Parallel()
	s := dnsblTree(t)
	staged(t, s, "id-m", ".v4all.example", "v4.example")
	feeds := []any{typedFeed("id-m", "Mine", "v4.example\n.v4all.example")}
	hides, denies := uses("Hide", "unbound", "", entryOf("feed", "id-m", "noaaaa")), uses("Block", "unbound", "", entryOf("feed", "id-m", "deny"))
	buildDNSBL(t, s, DNSBLInput{Settings: sharedDNSBL(feeds, []any{hides, denies}, nil)})
	modes := map[string]string{}
	for _, f := range manifestFeeds(t, s) {
		modes[f.Group] = f.Mode
	}
	if len(modes) != 2 || modes["DNSBL_Hide"] != dnsbl.NoAAAA || modes["DNSBL_Block"] != "deny" {
		t.Errorf("the modes are %v, want noaaaa for DNSBL_Hide and deny for DNSBL_Block", modes)
	}
	for want, groups := range map[bool][]any{false: {hides}, true: {hides, denies}} {
		if got := feedset.Read(sharedDNSBL(feeds, groups, nil), "").Lists[0].Denies; got != want {
			t.Errorf("with %d groups, the source denies: %v, want %v", len(groups), got, want)
		}
	}
}
