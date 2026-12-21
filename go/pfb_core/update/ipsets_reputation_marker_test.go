package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/eventlog"
)

// The /24s that Reputation blocks, which the event log marks (issue #5134).

const (
	repNet  = "192.0.2.0/24"
	repOnly = "Reputation" // what CheckListed names as the feed when no feed holds the address
)

// wantNow checks what CheckListed answers for a rule on list that blocked addr, of a feed that is gone, and that a row which names just
// that is listed, with the same marker.
func wantNow(t *testing.T, s IPSets, list, addr, feed, entry, alias, reputation string) {
	t.Helper()
	l := eventsOf(t, s)
	check := func(feed, entry string) map[string]any {
		b, err := json.Marshal(l.Check(eventlog.Logged{Action: firewall.Block, List: list, Feed: feed, Entry: entry, Address: netip.MustParseAddr(addr)}))
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if (got["holder"] != "") != (reputation != "") {
			t.Errorf("%s by %s: holder %v beside the /24 %q", addr, list, got["holder"], reputation)
		}
		delete(got, "holder")
		return got
	}
	want := map[string]any{"listed": false, "feed": feed, "entry": entry, "alias": alias, "reputation": reputation}
	if got := check("Was_v4", "192.0.2.254"); !reflect.DeepEqual(got, want) {
		t.Errorf("%s by %s: expected %v, actual %v", addr, list, want, got)
	}
	want = map[string]any{"listed": true, "feed": "", "entry": "", "alias": "", "reputation": reputation}
	if got := check(feed, entry); feed != "" && !reflect.DeepEqual(got, want) {
		t.Errorf("%s by %s, logged as (%s, %s): expected %v, actual %v", addr, list, feed, entry, want, got)
	}
}

func reputationFile(s IPSets) string {
	return filepath.Join(filepath.Dir(s.Folders["deny"]), "ip_lists.reputation")
}

func policySettings(policy map[string]any, groups ...any) map[string]map[string]any {
	settings := ipSettings(groups, nil)
	settings["policy/ip"] = policy
	return settings
}

func with(policy map[string]any, more map[string]any) map[string]any {
	policy = maps.Clone(policy)
	maps.Copy(policy, more)
	return policy
}

var reputations = map[string]map[string]any{
	"for each feed": {"max": true, "maxLimit": int64(2), "countryBlacklistAction": "block"},
	"dMax":          {"dMax": true, "dMaxLimit": int64(2), "countryBlacklistAction": "block"},
	"pMax":          {"pMax": true, "pMaxLimit": int64(2)},
}

// Scenario Outline: the issue's table
// GIVEN the feed A1 of the group A, which lists 192.0.2.9 and two more addresses of its /24
// WHEN a Reputation of <kind> blocks the /24, with De-Duplication and CIDR Aggregation on or off
// THEN 192.0.2.9 is blocked by the feed and Reputation, 192.0.2.77 by Reputation, and an address outside the /24 has no marker.
func TestAnAddressSaysThatReputationBlockedIt(t *testing.T) {
	t.Parallel()
	for kind, reputation := range reputations {
		for _, on := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, dedup and aggregation %t", kind, on), func(t *testing.T) {
				t.Parallel()
				s := ipTree(t)
				s.Geo = func(string) string { return "US" }
				parsed(t, s, "A1_v4", "192.0.2.9\n192.0.2.20\n192.0.2.40\n198.51.100.1\n")
				build(t, s, IPInput{Settings: policySettings(with(reputation, map[string]any{"dedup": on, "aggregate": on}), group("A", "Deny_Both", "deny", "A1"))})
				wantNow(t, s, "pfB_A_v4", "192.0.2.9", "A1_v4", "192.0.2.9", "pfB_A_v4", repNet)
				wantNow(t, s, "pfB_A_v4", "192.0.2.77", repOnly, repNet, "pfB_A_v4", repNet)
				wantNow(t, s, "pfB_A_v4", "198.51.100.1", "A1_v4", "198.51.100.1", "pfB_A_v4", "")
				// a combined list has no group of its own: the alias of the list that holds the address decides
				wantNow(t, s, "pfB_Deny_Aggregated_v4", "192.0.2.9", "A1_v4", "192.0.2.9", "pfB_A_v4", repNet)
				wantNow(t, s, "pfB_Deny_Aggregated_v4", "192.0.2.77", repOnly, repNet, "pfB_A_v4", repNet)
			})
		}
	}
}

// Scenario Outline: a /24 that does not come from Reputation
// GIVEN Reputation on, and a table that holds a /24 for <another reason>
// WHEN an address of it is blocked
// THEN there is no marker, and nothing is kept for the event log.
func TestASlash24OfAnotherOriginHasNoMarker(t *testing.T) {
	t.Parallel()
	hosts := "192.0.2.9\n192.0.2.20\n192.0.2.40\n"
	var nearlyAll strings.Builder
	for i := range 254 {
		fmt.Fprintf(&nearlyAll, "192.0.2.%d\n", i+1)
	}
	for reason, c := range map[string]struct{ first, second, feed, entry string }{
		"the feed lists it":                                 {repNet + "\n", "198.51.100.1\n", "A1_v4", repNet},
		"the feed lists it beside addresses of it":          {hosts + repNet + "\n", "198.51.100.1\n", "A1_v4", repNet},
		"CIDR Aggregation merged it":                        {"192.0.2.0/25\n192.0.2.128/25\n", "198.51.100.1\n", "A1_v4", repNet},
		"the feed holds nearly all addresses of it":         {nearlyAll.String(), "198.51.100.1\n", "A1_v4", repNet},
		"such a /24 that Suppression opened a part of":      {strings.ReplaceAll(nearlyAll.String(), "192.0.2.", "203.0.113."), "198.51.100.1\n", "A1_v4", ""},
		"another feed of the group lists it":                {hosts, repNet + "\n", "A1_v4", repNet},
		"another feed of the group lists a wider network":   {hosts, "192.0.0.0/16\n", "A1_v4", repNet},
		"Reputation is on, but no /24 is over its limit":    {"192.0.2.0/26\n", "192.0.2.77\n", "A1_v4", "192.0.2.0/26"},
		"the /24 is one that a suppressed network leaves":   {"203.0.112.0/23\n192.0.2.0/24\n", "198.51.100.1\n", "A1_v4", repNet},
		"the group's own Custom List or another holds rest": {"192.0.2.0/25\n192.0.2.128/26\n", "192.0.2.192/26\n", "A1_v4", ""},
	} {
		for kind, reputation := range reputations {
			t.Run(reason+", "+kind, func(t *testing.T) {
				t.Parallel()
				s := ipTree(t)
				s.Geo = func(string) string { return "US" }
				parsed(t, s, "A1_v4", c.first)
				parsed(t, s, "A2_v4", c.second)
				policy := with(reputation, map[string]any{"aggregate": true, "suppressionV4": []any{map[string]any{"cidr": "203.0.113.7/32"}}})
				build(t, s, IPInput{Settings: policySettings(policy, group("A", "Deny_Both", "deny", "A1", "A2"))})
				if c.entry != "" {
					wantNow(t, s, "pfB_A_v4", "192.0.2.50", c.feed, c.entry, "pfB_A_v4", "")
				}
				if b, err := os.ReadFile(reputationFile(s)); err != nil || string(b) != "{}" {
					t.Errorf("expected nothing kept, actual %s (%v)", b, err)
				}
			})
		}
	}
}

// Scenario: the feed that is named is one of the group whose rule matched
// GIVEN the groups A, of the feeds A1 and A2, and B, of the feed B1, which all hold addresses of a /24 that Reputation blocks
// WHEN an Update with De-Duplication put the /24 in the list of A1 alone
// THEN a rule on A names A2 for A2's address, and no feed for that of B1.
func TestTheFeedNamedWithReputationIsOfTheRulesGroup(t *testing.T) {
	t.Parallel()
	for kind, reputation := range reputations {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			s := ipTree(t)
			s.Geo = func(string) string { return "US" }
			parsed(t, s, "A1_v4", "192.0.2.9\n192.0.2.20\n192.0.2.40\n")
			parsed(t, s, "A2_v4", "192.0.2.9\n192.0.2.64/30\n")
			parsed(t, s, "B1_v4", "192.0.2.77\n")
			build(t, s, IPInput{Settings: policySettings(with(reputation, map[string]any{"dedup": true}), group("A", "Deny_Both", "deny", "A1", "A2"), group("B", "Deny_Both", "deny", "B1"))})
			wantNow(t, s, "pfB_A_v4", "192.0.2.65", "A2_v4", "192.0.2.64/30", "pfB_A_v4", repNet)
			wantNow(t, s, "pfB_A_v4", "192.0.2.77", repOnly, repNet, "pfB_A_v4", repNet)
			want := `{"pfB_A_v4":{"networks":["192.0.2.0/24"],"entries":{"A1_v4":["192.0.2.9","192.0.2.20","192.0.2.40"],"A2_v4":["192.0.2.9","192.0.2.64/30"]}}}`
			if b, err := os.ReadFile(reputationFile(s)); err != nil || string(b) != want {
				t.Errorf("expected the entries of the group's feeds alone, %s, actual %s (%v)", want, b, err)
			}
		})
	}
}

// WHEN Suppression opens addresses of a /24 that Reputation blocks THEN what is left of it is Reputation's still.
func TestASuppressedSlash24OfReputationKeepsItsMarker(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "A1_v4", "192.0.2.9\n192.0.2.20\n192.0.2.40\n")
	policy := with(reputations["pMax"], map[string]any{"suppressionV4": []any{map[string]any{"cidr": "192.0.2.20/32"}}})
	build(t, s, IPInput{Settings: policySettings(policy, group("A", "Deny_Both", "deny", "A1"))})
	wantNow(t, s, "pfB_A_v4", "192.0.2.9", "A1_v4", "192.0.2.9", "pfB_A_v4", repNet)
	wantNow(t, s, "pfB_A_v4", "192.0.2.77", repOnly, repNet, "pfB_A_v4", repNet)
}

// WHEN Suppression, for any entry, writes the lists as the fewest networks THEN two /24s of Reputation that became one network, or a part of
// a wider one beside a network the provider lists, keep their markers, and the provider's own network has none.
func TestSlash24sOfReputationThatSuppressionMergedKeepTheirMarkers(t *testing.T) {
	t.Parallel()
	for kind, reputation := range reputations {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			s := ipTree(t)
			s.Geo = func(string) string { return "US" }
			parsed(t, s, "A1_v4", "192.0.2.9\n192.0.2.20\n192.0.2.40\n192.0.3.9\n192.0.3.20\n192.0.3.40\n198.51.100.9\n198.51.100.20\n198.51.100.40\n198.51.101.0/24\n")
			policy := with(reputation, map[string]any{"suppressionV4": []any{map[string]any{"cidr": "203.0.113.7/32"}}})
			build(t, s, IPInput{Settings: policySettings(policy, group("A", "Deny_Both", "deny", "A1"))})
			if b, err := os.ReadFile(filepath.Join(s.Folders["deny"], "A1_v4.txt")); err != nil || !strings.Contains(string(b), "192.0.2.0/23\n") {
				t.Fatalf("expected Suppression to merge the /24s, actual %s (%v)", b, err)
			}
			wantNow(t, s, "pfB_A_v4", "192.0.2.9", "A1_v4", "192.0.2.9", "pfB_A_v4", repNet)
			wantNow(t, s, "pfB_A_v4", "192.0.3.77", repOnly, "192.0.3.0/24", "pfB_A_v4", "192.0.3.0/24")
			wantNow(t, s, "pfB_A_v4", "198.51.100.77", repOnly, "198.51.100.0/24", "pfB_A_v4", "198.51.100.0/24")
			wantNow(t, s, "pfB_A_v4", "198.51.101.77", "A1_v4", "198.51.100.0/23", "pfB_A_v4", "")
		})
	}
}

// WHEN Reputation puts a /24 in a group's Custom List THEN the answer names that list as its holder: no Suppression opens it.
func TestTheListThatHoldsASlash24OfReputationIsNamed(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "A_custom_v4", "192.0.2.9\n192.0.2.20\n192.0.2.40\n")
	parsed(t, s, "A1_v4", "198.51.100.9\n198.51.100.20\n198.51.100.40\n")
	g := group("A", "Deny_Both", "deny", "A1")
	g["customList"] = "192.0.2.9"
	build(t, s, IPInput{Settings: policySettings(reputations["pMax"], g)})
	for addr, want := range map[string]string{"192.0.2.77": "A_custom_v4", "198.51.100.77": "A1_v4"} {
		if got := eventsOf(t, s).Check(eventlog.Logged{Action: firewall.Block, List: "pfB_A_v4", Feed: "Was_v4", Entry: addr, Address: netip.MustParseAddr(addr)}); got.Holder != want {
			t.Errorf("%s: expected the holder %s, actual %+v", addr, want, got)
		}
	}
}

// Scenario Outline: an Update that changes no list
// GIVEN Reputation on, and an Update that kept what it did
// WHEN another Update runs after <a change>
// THEN it compares the lists again only when the change can move the answer, or when what was kept is lost.
func TestTheListsAreComparedAgainOnlyAfterAChange(t *testing.T) {
	t.Parallel()
	const old = `{"pfB_Kept_v4":{"networks":[],"entries":{}}}` // no comparison writes this
	permit := func(name string) map[string]any { return group(name, "Permit_Both", "permit", "P1") }
	for change, c := range map[string]struct {
		do      func(*testing.T, IPSets, *IPInput)
		compare bool
	}{
		"nothing":          {func(*testing.T, IPSets, *IPInput) {}, false},
		"a feed's entries": {func(t *testing.T, s IPSets, _ *IPInput) { parsed(t, s, "A1_v4", "192.0.2.9\n192.0.2.20\n192.0.2.50\n") }, true},
		"a limit": {func(_ *testing.T, _ IPSets, in *IPInput) {
			in.Settings["policy/ip"] = with(reputations["pMax"], map[string]any{"pMaxLimit": int64(1)})
		}, true},
		"the aliases": {func(_ *testing.T, _ IPSets, in *IPInput) {
			in.Settings = policySettings(reputations["pMax"], group("A", "Deny_Both", "deny", "A1"), permit("P"))
		}, true},
		"an upgrade": {func(t *testing.T, s IPSets, _ *IPInput) {
			if err := os.Remove(reputationFile(s)); err != nil {
				t.Fatal(err)
			}
		}, true},
		"damage": {func(t *testing.T, s IPSets, _ *IPInput) { touch(t, reputationFile(s), old[:9]) }, true},
		"a dnsbl Update with nothing kept": {func(t *testing.T, s IPSets, in *IPInput) {
			if err := os.Remove(reputationFile(s)); err != nil {
				t.Fatal(err)
			}
			dnsblip := filepath.Join(s.StateDir, "DNSBLIP_v4.txt")
			touch(t, dnsblip, "198.51.100.1\n198.51.100.2\n198.51.100.3\n")
			build(t, s, IPInput{Settings: in.Settings, DNSBLIPOnly: true, DNSBLIP: []GeoSet{{Alias: "DNSBLIP_v4", Group: "DNSBLIP", Family: "ipv4", Action: "Deny_Both", ListClass: "deny", Path: dnsblip}}})
		}, true},
	} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			s := ipTree(t)
			parsed(t, s, "A1_v4", "192.0.2.9\n192.0.2.20\n192.0.2.40\n")
			parsed(t, s, "P1_v4", "203.0.113.1\n")
			in := IPInput{Settings: policySettings(reputations["pMax"], group("A", "Deny_Both", "deny", "A1"))}
			build(t, s, in)
			touch(t, reputationFile(s), old)
			c.do(t, s, &in)
			build(t, s, in)
			b, err := os.ReadFile(reputationFile(s))
			if err != nil || (string(b) != old) != c.compare || c.compare && !strings.Contains(string(b), repNet) {
				t.Errorf("expected a comparison: %t, actual %s (%v)", c.compare, b, err)
			}
		})
	}
}

// Scenario: the entries follow the feeds, though the lists do not change
// GIVEN a /24 that Reputation blocks
// WHEN its feed drops one of its addresses, and Reputation still blocks the /24
// THEN that address is blocked by Reputation alone after that Update, one that changes nothing moves no digest, and once Reputation is
// off nothing is kept.
func TestTheReplacedEntriesAreThoseOfTheLastUpdate(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	groups := group("A", "Deny_Both", "deny", "A1")
	in := IPInput{Settings: policySettings(reputations["pMax"], groups)}
	parsed(t, s, "A1_v4", "192.0.2.9\n192.0.2.20\n192.0.2.40\n192.0.2.77\n")
	build(t, s, in)
	wantNow(t, s, "pfB_A_v4", "192.0.2.77", "A1_v4", "192.0.2.77", "pfB_A_v4", repNet)
	digest := listsDigest(t, s)
	build(t, s, in)
	if got := listsDigest(t, s); got != digest {
		t.Errorf("an Update that changed nothing moved the digest: %q, then %q", digest, got)
	}
	parsed(t, s, "A1_v4", "192.0.2.9\n192.0.2.20\n192.0.2.40\n")
	build(t, s, in)
	if got := listsDigest(t, s); got == digest {
		t.Error("the digest did not move with the entries")
	}
	wantNow(t, s, "pfB_A_v4", "192.0.2.77", repOnly, repNet, "pfB_A_v4", repNet)
	build(t, s, IPInput{Settings: policySettings(map[string]any{}, groups)})
	wantNow(t, s, "pfB_A_v4", "192.0.2.9", "A1_v4", "192.0.2.9", "pfB_A_v4", "")
	if _, err := os.Stat(reputationFile(s)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("expected no file without Reputation, actual %v", err)
	}
}

// Scenario: a dnsbl Update knows the entries of DNSBLIP alone
// GIVEN the group A with a /24 that Reputation blocks
// WHEN a dnsbl Update publishes DNSBLIP, with one too, and another one without
// THEN those of A stay, and those of DNSBLIP follow it.
func TestADNSBLUpdateKeepsTheMarkersOfTheGroups(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "A1_v4", "192.0.2.9\n192.0.2.20\n192.0.2.40\n")
	settings := policySettings(reputations["for each feed"], group("A", "Deny_Both", "deny", "A1"))
	build(t, s, IPInput{Settings: settings})
	dnsblip := filepath.Join(s.StateDir, "DNSBLIP_v4.txt")
	in := IPInput{Settings: settings, DNSBLIPOnly: true,
		DNSBLIP: []GeoSet{{Alias: "DNSBLIP_v4", Group: "DNSBLIP", Family: "ipv4", Action: "Deny_Both", ListClass: "deny", Path: dnsblip}}}
	touch(t, dnsblip, "198.51.100.1\n198.51.100.2\n198.51.100.3\n")
	build(t, s, in)
	wantNow(t, s, "pfB_DNSBLIP_v4", "198.51.100.77", repOnly, "198.51.100.0/24", "pfB_DNSBLIP_v4", "198.51.100.0/24")
	wantNow(t, s, "pfB_A_v4", "192.0.2.9", "A1_v4", "192.0.2.9", "pfB_A_v4", repNet)
	touch(t, dnsblip, "198.51.100.1\n")
	build(t, s, in)
	wantNow(t, s, "pfB_DNSBLIP_v4", "198.51.100.1", "DNSBLIP_v4", "198.51.100.1", "pfB_DNSBLIP_v4", "")
	wantNow(t, s, "pfB_A_v4", "192.0.2.77", repOnly, repNet, "pfB_A_v4", repNet)
}
