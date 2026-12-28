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
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/eventlog"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/ipset"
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
		return got
	}
	want := map[string]any{"listed": false, "feed": feed, "entry": entry, "alias": alias, "reputation": reputation, "custom": false}
	if got := check("Was_v4", "192.0.2.254"); !reflect.DeepEqual(got, want) {
		t.Errorf("%s by %s: expected %v, actual %v", addr, list, want, got)
	}
	want = map[string]any{"listed": true, "feed": "", "entry": "", "alias": "", "reputation": reputation, "custom": false}
	if got := check(feed, entry); !reflect.DeepEqual(got, want) {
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
		"the feed lists it":                                   {repNet + "\n", "198.51.100.1\n", "A1_v4", repNet},
		"the feed lists it beside addresses of it":            {hosts + repNet + "\n", "198.51.100.1\n", "A1_v4", repNet},
		"CIDR Aggregation merged it":                          {"192.0.2.0/25\n192.0.2.128/25\n", "198.51.100.1\n", "A1_v4", repNet},
		"the feed holds nearly all addresses of it":           {nearlyAll.String(), "198.51.100.1\n", "A1_v4", repNet},
		"such a /24 that Suppression opened a part of":        {strings.ReplaceAll(nearlyAll.String(), "192.0.2.", "203.0.113."), "198.51.100.1\n", "A1_v4", ""},
		"another feed of the group lists it":                  {hosts, repNet + "\n", "A1_v4", repNet},
		"another feed of the group lists a wider network":     {hosts, "192.0.0.0/16\n", "A1_v4", repNet},
		"Reputation is on, but no /24 is over its limit":      {"192.0.2.0/26\n", "192.0.2.77\n", "A1_v4", "192.0.2.0/26"},
		"the /24 is one that a suppressed network leaves":     {"203.0.112.0/23\n192.0.2.0/24\n", "198.51.100.1\n", "A1_v4", repNet},
		"the group's own Custom Source or another holds rest": {"192.0.2.0/25\n192.0.2.128/26\n", "192.0.2.192/26\n", "A1_v4", ""},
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
				if got := markedOf(t, s); len(got) > 0 {
					t.Errorf("expected nothing kept, actual %v", got)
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
			want := map[string]reputedNetworks{"pfB_A_v4": {Networks: []string{repNet}, Entries: map[string][]string{"A.A1_v4": {"192.0.2.9", "192.0.2.20", "192.0.2.40"}, "A.A2_v4": {"192.0.2.9", "192.0.2.64/30"}}}}
			if got := markedOf(t, s); !reflect.DeepEqual(got, want) {
				t.Errorf("expected the entries of the group's feeds alone, %v, actual %v", want, got)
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

// WHEN Suppression opens a part of a provider's network that is wider than a /24, beside a /24 of Reputation THEN the rest of the network has
// no marker.
func TestAWideNetworkThatSuppressionOpenedHasNoMarker(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "A1_v4", "198.18.0.0/15\n192.0.2.9\n192.0.2.20\n192.0.2.40\n")
	policy := with(reputations["pMax"], map[string]any{"suppressionV4": []any{map[string]any{"cidr": "198.18.0.0/24"}}})
	build(t, s, IPInput{Settings: policySettings(policy, group("A", "Deny_Both", "deny", "A1"))})
	if got := markedOf(t, s)["pfB_A_v4"].Networks; !slices.Equal(got, []string{repNet}) {
		t.Errorf("expected %s alone, actual %d networks: %.200q", repNet, len(got), got)
	}
	wantNow(t, s, "pfB_A_v4", "198.18.1.1", "A1_v4", "198.18.1.0/24", "pfB_A_v4", "")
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
			if b, err := os.ReadFile(filepath.Join(s.Folders["deny"], "A.A1_v4.txt")); err != nil || !strings.Contains(string(b), "192.0.2.0/23\n") {
				t.Fatalf("expected Suppression to merge the /24s, actual %s (%v)", b, err)
			}
			wantNow(t, s, "pfB_A_v4", "192.0.2.9", "A1_v4", "192.0.2.9", "pfB_A_v4", repNet)
			wantNow(t, s, "pfB_A_v4", "192.0.3.77", repOnly, "192.0.3.0/24", "pfB_A_v4", "192.0.3.0/24")
			wantNow(t, s, "pfB_A_v4", "198.51.100.77", repOnly, "198.51.100.0/24", "pfB_A_v4", "198.51.100.0/24")
			wantNow(t, s, "pfB_A_v4", "198.51.101.77", "A1_v4", "198.51.100.0/23", "pfB_A_v4", "")
		})
	}
}

// Scenario Outline: whether a Suppression could open the address
// GIVEN the group A with a Custom Source and the feed A1, and a /24 that Reputation put in the list of <one or both>
// WHEN a row of an address of it is checked
// THEN the answer says whether the Custom Source, as it is published, holds the address, whichever feed the row names.
func TestARowSaysThatTheCustomListHoldsTheAddress(t *testing.T) {
	t.Parallel()
	const three = "192.0.2.9\n192.0.2.20\n192.0.2.40\n"
	for name, c := range map[string]struct {
		custom, feed string
		addr         string
		want         bool
	}{
		"the /24 is in the Custom Source":                               {three, "198.51.100.1\n", "192.0.2.77", true},
		"and the Custom Source has the address itself":                  {three, "192.0.2.9\n", "192.0.2.9", true},
		"and the feed has the address itself":                           {three, "192.0.2.50\n", "192.0.2.50", true},
		"the /24 is in the feed's list":                                 {"198.51.100.1\n", three, "192.0.2.9", false},
		"and the Custom Source has the address itself, beside the feed": {"192.0.2.9\n", three, "192.0.2.9", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := ipTree(t)
			s.Geo = func(string) string { return "US" }
			parsed(t, s, "A_custom_v4", c.custom)
			parsed(t, s, "A1_v4", c.feed)
			g := group("A", "Deny_Both", "deny", "A1")
			g["customList"] = "192.0.2.9"
			build(t, s, IPInput{Settings: policySettings(reputations["for each feed"], g)})
			l := eventsOf(t, s)
			for _, list := range []string{"pfB_A_v4", "pfB_Deny_Aggregated_v4"} {
				for _, row := range []eventlog.Logged{{Feed: "Was_v4", Entry: c.addr}, {Feed: repOnly, Entry: repNet}, {Feed: "A_custom_v4", Entry: c.addr}, {Feed: "A1_v4", Entry: c.addr}} {
					row.Action, row.List, row.Address = firewall.Block, list, netip.MustParseAddr(c.addr)
					if got := l.Check(row); got.Reputation != repNet || got.Custom != c.want {
						t.Errorf("%+v: expected the Custom Source to hold it: %t, actual %+v", row, c.want, got)
					}
				}
			}
		})
	}
}

// Scenario Outline: an address that Suppression took out of the /24
// GIVEN a feed whose /24 Reputation blocks, less a suppressed address
// WHEN the group's Custom Source holds that address by <an entry of its own>
// THEN it is blocked by the Custom Source alone, and the addresses beside it by Reputation still.
func TestASuppressedAddressOfACustomListIsNotBlockedByReputation(t *testing.T) {
	t.Parallel()
	for _, own := range []string{"192.0.2.77", "192.0.2.76/30"} {
		t.Run(own, func(t *testing.T) {
			t.Parallel()
			s := ipTree(t)
			parsed(t, s, "A1_v4", "192.0.2.9\n192.0.2.20\n192.0.2.40\n")
			parsed(t, s, "A_custom_v4", own+"\n")
			g := group("A", "Deny_Both", "deny", "A1")
			g["customList"] = own
			// not pMax, which would put the /24 in the Custom Source too
			policy := with(reputations["for each feed"], map[string]any{"suppressionV4": []any{map[string]any{"cidr": "192.0.2.76/30"}}})
			s.Geo = func(string) string { return "US" }
			build(t, s, IPInput{Settings: policySettings(policy, g)})
			wantNow(t, s, "pfB_A_v4", "192.0.2.77", "A_custom_v4", own, "pfB_A_v4", "")
			wantNow(t, s, "pfB_A_v4", "192.0.2.80", repOnly, repNet, "pfB_A_v4", repNet)
		})
	}
}

// Scenario Outline: the file is for the logs, so it holds back no blocking
// GIVEN Reputation on, and something that cannot be replaced where the file is
// WHEN an IP Update has a new list
// THEN it publishes the list and its digest, reports the file, and no old marker is left; the next Update makes the file again.
func TestAReputationFileThatCannotBeWrittenHoldsBackNoBlocking(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	in := IPInput{Settings: policySettings(reputations["pMax"], group("A", "Deny_Both", "deny", "A1"))}
	parsed(t, s, "A1_v4", "192.0.2.9\n192.0.2.20\n192.0.2.40\n")
	build(t, s, in)
	digest := listsDigest(t, s)
	if err := os.Remove(reputationFile(s)); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(reputationFile(s), "in the way"), 0o700); err != nil {
		t.Fatal(err)
	}
	parsed(t, s, "A1_v4", "192.0.2.9\n192.0.2.20\n192.0.2.40\n198.51.100.1\n")
	out := build(t, s, in)
	if got := body(t, s.Store, "ip-set/A/ipv4"); !slices.Contains(got, "198.51.100.1") {
		t.Errorf("expected the new list published, actual %v", got)
	}
	if len(out.Issues) != 1 || out.Issues[0].Code != "reputation_not_recorded" {
		t.Errorf("expected the file reported, actual %+v", out.Issues)
	}
	if got := listsDigest(t, s); got == digest {
		t.Error("the digest did not move with the list")
	}
	wantNow(t, s, "pfB_A_v4", "192.0.2.9", "A1_v4", repNet, "pfB_A_v4", "")
	if err := os.RemoveAll(reputationFile(s)); err != nil {
		t.Fatal(err)
	}
	if out := build(t, s, in); len(out.Issues) != 0 {
		t.Errorf("expected no issue once the file can be written, actual %+v", out.Issues)
	}
	wantNow(t, s, "pfB_A_v4", "192.0.2.9", "A1_v4", "192.0.2.9", "pfB_A_v4", repNet)
}

// Scenario Outline: a dnsbl Update changes the entry of DNSBLIP alone
// GIVEN the group A and DNSBLIP, each with a /24 of Reputation
// WHEN a dnsbl Update runs after <a change>
// THEN A keeps its marker, as its table does, and DNSBLIP has none that its new list does not have.
func TestADNSBLUpdateChangesNoOtherMarker(t *testing.T) {
	t.Parallel()
	for change, do := range map[string]func(*IPInput){
		"Reputation is off":     func(in *IPInput) { in.Settings["policy/ip"] = map[string]any{} },
		"DNSBLIP is no Deny":    func(in *IPInput) { in.DNSBLIP[0].Action, in.DNSBLIP[0].ListClass = "Alias_Native", "native" },
		"DNSBLIP is off":        func(in *IPInput) { in.DNSBLIP = []GeoSet{} },
		"DNSBLIP is not listed": func(in *IPInput) { in.DNSBLIP = nil },
	} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			s := ipTree(t)
			parsed(t, s, "A1_v4", "192.0.2.9\n192.0.2.20\n192.0.2.40\n")
			dnsblip := filepath.Join(s.StateDir, "DNSBLIP_v4.txt")
			touch(t, dnsblip, "198.51.100.1\n198.51.100.2\n198.51.100.3\n")
			continent := filepath.Join(s.Folders["deny"], "pfB_Asia_v4.txt")
			touch(t, continent, "203.0.113.0/24\n")
			in := IPInput{Settings: policySettings(reputations["pMax"], group("A", "Deny_Both", "deny", "A1")),
				GeoSets: []GeoSet{{Alias: "pfB_Asia_v4", Group: "Asia", Family: "ipv4", Action: "Deny_Both", ListClass: "deny", Path: continent, Changed: true}},
				DNSBLIP: []GeoSet{{Alias: "DNSBLIP_v4", Group: "DNSBLIP", Family: "ipv4", Action: "Deny_Both", ListClass: "deny", Path: dnsblip}}}
			build(t, s, in)
			if got := markedOf(t, s); len(got) != 2 {
				t.Fatalf("expected both marked, actual %v", got)
			}
			if text := fileText(t, reputationFile(s)); strings.Contains(text, "Asia") {
				t.Errorf("Reputation skips a continent, which was compared: %s", text)
			}
			do(&in)
			in.DNSBLIPOnly = true
			build(t, s, in)
			if got := slices.Collect(maps.Keys(markedOf(t, s))); !slices.Equal(got, []string{"pfB_A_v4"}) {
				t.Errorf("expected A alone marked, actual %v", got)
			}
		})
	}
}

// Scenario Outline: what is kept is what a comparison gives
// GIVEN Reputation on, a group and DNSBLIP, which hold addresses of one /24
// WHEN IP, dnsbl, unchanged and failed Updates run in every order of three
// THEN after each the kept /24s and entries are those of the lists as that Update read and published them.
func TestWhatReputationDidIsKeptRightInEveryOrderOfUpdates(t *testing.T) {
	t.Parallel()
	for kind, reputation := range reputations {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			s := ipTree(t)
			s.Geo = func(string) string { return "US" }
			dnsblip := filepath.Join(s.StateDir, "DNSBLIP_v4.txt")
			in := IPInput{Settings: policySettings(reputation, group("A", "Deny_Both", "deny", "A1")),
				DNSBLIP: []GeoSet{{Alias: "DNSBLIP_v4", Group: "DNSBLIP", Family: "ipv4", Action: "Deny_Both", ListClass: "deny", Path: dnsblip}}}
			feeds := []string{"192.0.2.1\n", "192.0.2.1\n192.0.2.6\n192.0.2.7\n", "198.51.100.1\n"}
			ips := []string{"192.0.2.3\n192.0.2.4\n192.0.2.5\n", "192.0.2.3\n"}
			parsed(t, s, "A1_v4", feeds[0])
			touch(t, dnsblip, ips[0])
			feed, ip := 0, 0
			names := map[string]string{"pfB_A_v4": "A.A1_v4", "pfB_DNSBLIP_v4": "DNSBLIP_v4"}
			read := map[string]string{} // by alias, as the last Update that built it read it
			steps := map[string]func(){
				"unchanged": func() { build(t, s, in); read["pfB_A_v4"], read["pfB_DNSBLIP_v4"] = feeds[feed], ips[ip] },
				"dnsbl": func() {
					only := in
					only.DNSBLIPOnly = true
					build(t, s, only)
					read["pfB_DNSBLIP_v4"] = ips[ip]
				},
			}
			steps["feed"] = func() {
				feed = (feed + 1) % len(feeds)
				parsed(t, s, "A1_v4", feeds[feed])
				steps["unchanged"]()
			}
			steps["DNSBLIP"] = func() {
				ip = (ip + 1) % len(ips)
				touch(t, dnsblip, ips[ip])
				steps["dnsbl"]()
			}
			steps["failed"] = func() { // the state is saved and the lists are written, the file is not
				feed = (feed + 1) % len(feeds)
				parsed(t, s, "A1_v4", feeds[feed])
				groups := filepath.Join(filepath.Dir(s.Folders["deny"]), listGroupsFile)
				if err := os.RemoveAll(groups); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Join(groups, "in the way"), 0o700); err != nil {
					t.Fatal(err)
				}
				before := fileText(t, reputationFile(s))
				if _, err := s.Build(t.Context(), in); err == nil {
					t.Fatal("expected the Update to fail")
				}
				if got := fileText(t, reputationFile(s)); got != before {
					t.Fatalf("the failed Update wrote %s, before %s", got, before)
				}
				if err := os.RemoveAll(groups); err != nil {
					t.Fatal(err)
				}
				steps["unchanged"]()
			}
			kinds := slices.Sorted(maps.Keys(steps))
			marked, log := 0, []string{"unchanged"}
			steps["unchanged"]()
			for _, a := range kinds {
				for _, b := range kinds {
					for _, c := range kinds {
						for _, step := range []string{a, b, c} {
							steps[step]()
							log = append(log, step)
							want := map[string]reputedNetworks{}
							for alias, name := range names {
								left, err := os.ReadFile(filepath.Join(s.Folders["deny"], name+".txt"))
								if err != nil {
									t.Fatal(err)
								}
								if networks, entries := ipset.ReputationIn([]ipset.Feed{{Name: name, Text: read[alias]}}, []string{string(left)}, false); networks != nil {
									want[alias] = reputedNetworks{Networks: networks, Entries: entries}
									marked++
								}
							}
							if got := markedOf(t, s); !reflect.DeepEqual(got, want) {
								t.Fatalf("after %q: expected %v, actual %v", log[max(0, len(log)-6):], want, got)
							}
						}
					}
				}
			}
			if marked == 0 {
				t.Error("no Update marked anything")
			}
		})
	}
}

// markedOf is what is kept of the aliases with a /24 of Reputation.
func markedOf(t *testing.T, s IPSets) map[string]reputedNetworks {
	t.Helper()
	kept := map[string]reputedNetworks{}
	if err := json.Unmarshal([]byte(fileText(t, reputationFile(s))), &kept); err != nil {
		t.Fatal(err)
	}
	maps.DeleteFunc(kept, func(_ string, r reputedNetworks) bool { return r.Networks == nil })
	for alias, r := range kept {
		kept[alias] = reputedNetworks{Networks: r.Networks, Entries: r.Entries}
	}
	return kept
}

// Scenario Outline: an alias is compared again only when its lists or their settings changed
// GIVEN Reputation on, and an Update that kept what it did
// WHEN another Update runs after <a change>
// THEN what is kept of the alias stays as it is, or is made again.
func TestTheListsAreComparedAgainOnlyAfterAChange(t *testing.T) {
	t.Parallel()
	const mark = "100.64.0.0/24" // put in the file, where no comparison writes it
	for change, c := range map[string]struct {
		do      func(*testing.T, IPSets, *IPInput)
		compare bool
	}{
		"nothing": {func(*testing.T, IPSets, *IPInput) {}, false},
		"another group": {func(_ *testing.T, _ IPSets, in *IPInput) {
			in.Settings = policySettings(reputations["pMax"], group("A", "Deny_Both", "deny", "A1"), group("P", "Permit_Both", "permit", "P1"))
		}, false},
		"feed's entries": {func(t *testing.T, s IPSets, _ *IPInput) { parsed(t, s, "A1_v4", "192.0.2.9\n192.0.2.20\n192.0.2.50\n") }, true},
		"published list": {func(_ *testing.T, _ IPSets, in *IPInput) {
			in.Settings["policy/ip"] = with(reputations["pMax"], map[string]any{"suppressionV4": []any{map[string]any{"cidr": "192.0.2.77/32"}}})
		}, true},
		"full /24": {func(_ *testing.T, _ IPSets, in *IPInput) {
			in.Settings["policy/ip"] = with(reputations["pMax"], map[string]any{"dedup": true})
		}, true},
		"upgrade": {func(t *testing.T, s IPSets, _ *IPInput) {
			if err := os.Remove(reputationFile(s)); err != nil {
				t.Fatal(err)
			}
		}, true},
		"damage":      {func(t *testing.T, s IPSets, _ *IPInput) { touch(t, reputationFile(s), `{"pfB_A_v4"`) }, true},
		"a null file": {func(t *testing.T, s IPSets, _ *IPInput) { touch(t, reputationFile(s), "null") }, true},
	} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			s := ipTree(t)
			parsed(t, s, "A1_v4", "192.0.2.9\n192.0.2.20\n192.0.2.40\n")
			parsed(t, s, "P1_v4", "203.0.113.1\n")
			in := IPInput{Settings: policySettings(reputations["pMax"], group("A", "Deny_Both", "deny", "A1"))}
			build(t, s, in)
			touch(t, reputationFile(s), strings.Replace(fileText(t, reputationFile(s)), repNet, mark, 1))
			c.do(t, s, &in)
			build(t, s, in)
			want := mark
			if c.compare {
				want = repNet
			}
			if got := markedOf(t, s)["pfB_A_v4"].Networks; !slices.Equal(got, []string{want}) {
				t.Errorf("expected %s, actual %v", want, got)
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

func fileText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
