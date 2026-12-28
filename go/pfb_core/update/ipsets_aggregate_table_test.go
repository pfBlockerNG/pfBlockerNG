package update

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// CIDR Aggregation of a group's whole table (issue #5132): the lists of the feeds stay as they are, the published set is merged.

// Scenario Outline: CIDR Aggregation merges a table across its feeds
// GIVEN a group of each class whose two feeds hold one half of a network each, DNSBLIP, and the combined alias of the class
// WHEN the sets are built with CIDR Aggregation on
// THEN the group's table and the combined one hold the whole network, and each feed's list still holds its own half
// WHEN they are built with it off THEN the group's table holds the two halves.
func TestCIDRAggregationMergesATableAcrossItsFeeds(t *testing.T) {
	t.Parallel()
	for class, action := range map[string]string{"deny": "Deny_Both", "permit": "Permit_Both", "match": "Match_Both", "native": "Alias_Native"} {
		for _, agg := range []bool{true, false} {
			s := ipTree(t)
			lists := map[string]string{"A_v4": "192.0.2.0/25\n", "B_v4": "192.0.2.128/25\n", "A_v6": "2001:db8::/65\n", "B_v6": "2001:db8:0:0:8000::/65\n"}
			for name, text := range lists {
				parsed(t, s, name, text)
			}
			dnsblip := filepath.Join(t.TempDir(), "DNSBLIP_v4.txt")
			touch(t, dnsblip, "192.0.3.0/24\n")
			groups := []any{group("G", action, class, "A", "B")}
			settings := ipSettings(groups, groups)
			settings["policy/ip"] = map[string]any{"aggregate": agg, "aggregates": []any{map[string]any{"class": class}}}
			build(t, s, IPInput{Settings: settings,
				DNSBLIP: []GeoSet{{Alias: "DNSBLIP_v4", Group: "DNSBLIP", Family: "ipv4", Action: action, ListClass: class, Path: dnsblip, Changed: true}}})
			want := map[string][]string{"ip-set/G/ipv4": {"192.0.2.0/24"}, "ip-set/G/ipv6": {"2001:db8::/64"}, "ip-set/DNSBLIP/ipv4": {"192.0.3.0/24"}}
			if !agg {
				want["ip-set/G/ipv4"], want["ip-set/G/ipv6"] = []string{"192.0.2.0/25", "192.0.2.128/25"}, []string{"2001:db8:0:0:8000::/65", "2001:db8::/65"}
			}
			want["ip-aggregate/"+class+"/ipv4"], want["ip-aggregate/"+class+"/ipv6"] = []string{"192.0.2.0/23"}, []string{"2001:db8::/64"}
			for id, w := range want {
				if got := body(t, s.Store, id); !slices.Equal(got, w) {
					t.Errorf("CIDR Aggregation %v, %s: expected %q, actual %q", agg, id, w, got)
				}
			}
			for name, text := range lists {
				if b, _ := os.ReadFile(filepath.Join(s.Folders[class], "G."+name+".txt")); string(b) != text {
					t.Errorf("CIDR Aggregation %v, %s/%s.txt: expected %q, actual %q", agg, class, name, text, b)
				}
			}
		}
	}
}

// Scenario: a feed's list keeps the provider's own entries
// GIVEN a feed of each class, DNSBLIP and a continent, each of rows that make one network
// WHEN the sets are built with CIDR Aggregation on
// THEN each table holds the network, and each list the rows as they were parsed: an IPv4 Deny feed's and DNSBLIP's are still merged
// first, and so is a continent's in memory only, as Reputation counts the rows of a /24 after that.
func TestAFeedsListKeepsTheProvidersEntries(t *testing.T) {
	t.Parallel()
	for class, action := range map[string]string{"deny": "Deny_Both", "permit": "Permit_Both", "match": "Match_Both", "native": "Alias_Native"} {
		for family, c := range map[string]struct{ rows, whole string }{
			"ipv4": {"192.0.2.1\n192.0.2.0/25\n192.0.2.128/25\n", "192.0.2.0/24"},
			"ipv6": {"2001:db8::1\n2001:db8::/65\n2001:db8:0:0:8000::/65\n", "2001:db8::/64"},
		} {
			s := ipTree(t)
			suffix := "_" + short(family)
			parsed(t, s, "F"+suffix, c.rows)
			dnsblip, continent := filepath.Join(t.TempDir(), "DNSBLIP"+suffix+".txt"), filepath.Join(s.Folders[class], "pfB_Asia"+suffix+".txt")
			touch(t, dnsblip, c.rows)
			touch(t, continent, c.rows)
			groups := map[string][]any{family: {group("G", action, class, "F")}}
			settings := ipSettings(groups["ipv4"], groups["ipv6"])
			settings["policy/ip"] = map[string]any{"aggregate": true}
			set := func(alias, name, path string) []GeoSet {
				return []GeoSet{{Alias: alias + suffix, Group: name, Family: family, Action: action, ListClass: class, Path: path, Changed: true}}
			}
			build(t, s, IPInput{Settings: settings, GeoSets: set("pfB_Asia", "Asia", continent), DNSBLIP: set("DNSBLIP", "DNSBLIP", dnsblip)})
			for _, name := range []string{"G", "Asia", "DNSBLIP"} {
				if got := body(t, s.Store, "ip-set/"+name+"/"+family); !slices.Equal(got, []string{c.whole}) {
					t.Errorf("%s, ip-set/%s/%s: expected %q, actual %q", class, name, family, c.whole, got)
				}
			}
			for _, name := range []string{"G.F", "pfB_Asia", "DNSBLIP"} {
				want := c.rows
				if class == "deny" && family == "ipv4" && name != "pfB_Asia" {
					want = c.whole + "\n"
				}
				b, err := os.ReadFile(filepath.Join(s.Folders[class], name+suffix+".txt"))
				if err != nil || string(b) != want {
					t.Errorf("%s/%s%s.txt: expected %q, actual %q, %v", class, name, suffix, want, b, err)
				}
			}
		}
	}
}

// Scenario: an address unlocked inside a network two feeds make stays open until its unlock ends
// GIVEN a Deny group and the Deny aggregate whose table holds a network that neither feed holds whole
// WHEN the sets are built during the unlock THEN both tables hold the network but for that address, merged, and name it as unlocked
// WHEN they are built after it THEN both hold the whole network again.
func TestAnUnlockInsideANetworkMergedAcrossFeeds(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		family, a, b, whole, address, table string
		open                                []string
	}{
		{"ipv4", "192.0.2.0/30\n", "192.0.2.4/30\n", "192.0.2.0/29", "192.0.2.5", "pfB_G_v4", []string{"192.0.2.0/30", "192.0.2.4", "192.0.2.6/31"}},
		{"ipv6", "2001:db8::10/126\n", "2001:db8::14/126\n", "2001:db8::10/125", "2001:db8::15", "pfB_G_v6", []string{"2001:db8::10/126", "2001:db8::14", "2001:db8::16/127"}},
	} {
		s := ipTree(t)
		suffix := "_" + short(c.family)
		parsed(t, s, "A"+suffix, c.a)
		parsed(t, s, "B"+suffix, c.b)
		groups := []any{group("G", "Deny_Both", "deny", "A", "B")}
		settings := ipSettings(groups, nil)
		if c.family == "ipv6" {
			settings = ipSettings(nil, groups)
		}
		settings["policy/ip"] = map[string]any{"aggregate": true, "aggregates": []any{map[string]any{"class": "deny"}}}
		for i, step := range []struct {
			holes []IPHole
			want  []string
		}{{nil, []string{c.whole}}, {[]IPHole{{Address: c.address, Table: c.table, Expires: 1}}, c.open}, {nil, []string{c.whole}}} {
			build(t, s, IPInput{Settings: settings, Holes: step.holes})
			for _, id := range []string{"ip-set/G/" + c.family, "ip-aggregate/deny/" + c.family} {
				if got := body(t, s.Store, id); !slices.Equal(got, step.want) {
					t.Errorf("%s, build %d: expected %q, actual %q", id, i, step.want, got)
				}
				if step.holes != nil {
					wantUnlocked(t, s.Store, id, c.address)
				} else {
					wantUnlocked(t, s.Store, id)
				}
			}
			for _, table := range []string{c.table, "pfB_Deny_Aggregated" + suffix} { // what finds the tables the unlock's end puts the address back into
				if ok, err := Covers(s.Store, table, c.address); !ok || err != nil {
					t.Errorf("%s, build %d: expected Core to know that the table covers %s, actual %v, %v", table, i, c.address, ok, err)
				}
			}
		}
	}
}

// Scenario: the first Update after an upgrade republishes a table once
// GIVEN CIDR Aggregation on and the generation the package before #5132 published, its feeds' networks unmerged
// WHEN the sets are built twice with nothing changed
// THEN the first build publishes the next generation, merged, and the second leaves it.
func TestAnUpgradeRepublishesATableOnce(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "A_v4", "192.0.2.0/25\n")
	parsed(t, s, "B_v4", "192.0.2.128/25\n")
	const id = "ip-set/G/ipv4"
	meta := map[string]any{"action": "deny", "listClass": "deny", "direction": []string{"egress", "ingress"}}
	if _, err := s.Store.Publish(id, []string{"192.0.2.0/25", "192.0.2.128/25"}, meta); err != nil {
		t.Fatal(err)
	}
	settings := ipSettings([]any{group("G", "Deny_Both", "deny", "A", "B")}, nil)
	settings["policy/ip"] = map[string]any{"aggregate": true}
	for i := range 2 {
		out := build(t, s, IPInput{Settings: settings})
		if r, _ := resourceOf(out, id); r.Generation != 2 || r.Entries != 1 {
			t.Errorf("build %d: expected generation 2 with 1 entry, actual %d with %d", i, r.Generation, r.Entries)
		}
	}
}

// Scenario: merging a table changes none of its addresses
// GIVEN random groups of both families and every class, with random policies, custom lists, suppressions and unlocks
// WHEN the sets are built with CIDR Aggregation on
// THEN each table holds exactly the addresses of its lists but for the unlocked ones, no two of its networks overlap, and no two
// are the halves of one network.
func TestAMergedTableHoldsExactlyTheAddressesOfItsLists(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(5132, 1))
	// every row lies in base, small enough to test each address of it
	base := map[string]netip.Prefix{"ipv4": netip.MustParsePrefix("203.0.113.0/24"), "ipv6": netip.MustParsePrefix("2001:db8::ff00/120")}
	random := func(family string, shortest int) netip.Prefix {
		a := base[family].Addr().AsSlice()
		a[len(a)-1] = byte(r.IntN(256))
		addr, _ := netip.AddrFromSlice(a)
		return netip.PrefixFrom(addr, addr.BitLen()-r.IntN(9-shortest)).Masked()
	}
	merged := 0
	for round := range 30 {
		s := ipTree(t)
		actions := map[string]string{"deny": []string{"Deny_Both", "Deny_Inbound", "Alias_Deny"}[r.IntN(3)], "permit": "Permit_Both", "match": "Match_Both", "native": "Alias_Native"}
		groups := map[string][]any{}
		var holes []IPHole
		kept := map[string]bool{} // the custom lists, whose addresses no unlock opens
		for _, family := range []string{"ipv4", "ipv6"} {
			suffix := "_" + short(family)
			rows := func() string {
				var b strings.Builder
				for range r.IntN(12) {
					p := random(family, 2) // /26 and /122 at most: a wider one hides the rest
					if p.IsSingleIP() {
						fmt.Fprintln(&b, p.Addr())
					} else {
						fmt.Fprintln(&b, p)
					}
				}
				return b.String()
			}
			for _, class := range classes {
				g := group("G"+class, actions[class], class, class+"A", class+"B", class+"C")
				for _, feed := range []string{"A", "B", "C"} {
					parsed(t, s, class+feed+suffix, rows())
				}
				if r.IntN(2) == 0 {
					g["customList"] = "x"
					parsed(t, s, "G"+class+"_custom"+suffix, rows())
					kept["G"+class+"_custom"+suffix] = true
				}
				groups[family] = append(groups[family], g)
				holes = append(holes, IPHole{Address: random(family, 8).Addr().String(), Table: "pfB_G" + class + suffix, Expires: 1})
			}
		}
		settings := ipSettings(groups["ipv4"], groups["ipv6"])
		settings["policy/ip"] = map[string]any{"aggregate": true, "dedup": r.IntN(2) == 0, "pMax": r.IntN(4) == 0, "pMaxLimit": int64(5),
			"suppressionV4": cidrs(random("ipv4", 4).String()), "suppressionV6": cidrs(random("ipv6", 4).String()),
			"aggregates": []any{map[string]any{"class": "deny"}, map[string]any{"class": "permit"}, map[string]any{"class": "match"}, map[string]any{"class": "native"}}}
		build(t, s, IPInput{Settings: settings, Holes: holes})

		networks := func(rows []string, family string) (out []netip.Prefix) {
			for _, row := range rows {
				p, err := apply.Network(row, family)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, p)
			}
			return out
		}
		for _, family := range []string{"ipv4", "ipv6"} {
			suffix := "_" + short(family)
			for _, class := range classes {
				var listed, fixed []netip.Prefix // of every list, and of the custom ones
				for _, name := range []string{class + "A", class + "B", class + "C", "G" + class + "_custom"} {
					b, err := os.ReadFile(filepath.Join(s.Folders[class], "G"+class+"."+name+suffix+".txt"))
					if err != nil && !(os.IsNotExist(err) && strings.HasSuffix(name, "_custom")) { // only some rounds have one
						t.Fatal(err)
					}
					ps := networks(strings.Fields(string(b)), family)
					listed = append(listed, ps...)
					if kept[name+suffix] {
						fixed = append(fixed, ps...)
					}
				}
				for id, table := range map[string]string{"ip-set/G" + class + "/" + family: "pfB_G" + class + suffix, "ip-aggregate/" + class + "/" + family: ""} {
					got := networks(body(t, s.Store, id), family)
					for a := base[family].Addr(); base[family].Contains(a); a = a.Next() {
						in := func(ps []netip.Prefix) bool {
							return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(a) })
						}
						open := slices.ContainsFunc(holes, func(h IPHole) bool { return h.Address == a.String() && (class == "deny" || h.Table == table) })
						if want := in(listed) && (!open || in(fixed)); in(got) != want {
							t.Fatalf("round %d, %s: expected it to hold %s: %v, actual %v: %v", round, id, a, want, !want, got)
						}
					}
					for i, p := range got {
						if !base[family].Contains(p.Addr()) || p.Bits() < base[family].Bits() {
							t.Fatalf("round %d, %s: %s is outside its lists", round, id, p)
						}
						for _, q := range got[i+1:] {
							if p.Overlaps(q) || p.Bits() == q.Bits() && netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked().Contains(q.Addr()) {
								t.Fatalf("round %d, %s: %s and %s are one network or overlap: %v", round, id, p, q, got)
							}
						}
					}
					if len(got) < len(listed) {
						merged++
					}
				}
			}
		}
	}
	if merged < 200 {
		t.Errorf("expected at least 200 tables smaller than their lists, actual %d: the rounds test too little", merged)
	}
}

// Scenario: a table of networks wider than a /24 loses no address of its feeds
// GIVEN random Deny feeds of hosts and of networks of 21 to 32 bits, some with all hosts of a /24, with and without
// De-Duplication and pMax
// WHEN the sets are built with CIDR Aggregation on
// THEN the group's table and the combined one hold every address of the feeds, also where a /24 took the place of rows beside a
// wider network that starts in it (issue #5128).
func TestAMergedTableOfWiderNetworksLosesNoAddress(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(5132, 2))
	for round := range 40 {
		s := ipTree(t)
		var fed [4096]bool // the addresses of 198.18.0.0/20
		for _, feed := range []string{"A_v4", "B_v4", "C_v4"} {
			var b strings.Builder
			row := func(third, last, bits int) {
				p := netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18, byte(third), byte(last)}), bits).Masked()
				fmt.Fprintln(&b, p)
				a := p.Addr().As4()
				first := int(a[2])<<8 | int(a[3])
				for i := range 1 << (32 - bits) {
					fed[first+i] = true
				}
			}
			for range r.IntN(8) {
				row(r.IntN(3), r.IntN(256), 24+r.IntN(9))
			}
			if r.IntN(3) == 0 {
				row(4*r.IntN(4), 0, 21+r.IntN(3))
			}
			if r.IntN(4) == 0 {
				for i := range 254 {
					row(0, i+1, 32)
				}
			}
			parsed(t, s, feed, b.String())
		}
		settings := ipSettings([]any{group("G", "Deny_Both", "deny", "A", "B", "C")}, nil)
		settings["policy/ip"] = map[string]any{"aggregate": true, "dedup": r.IntN(2) == 0, "pMax": r.IntN(4) > 0, "pMaxLimit": int64(2),
			"aggregates": []any{map[string]any{"class": "deny"}}}
		build(t, s, IPInput{Settings: settings})
		for _, id := range []string{"ip-set/G/ipv4", "ip-aggregate/deny/ipv4"} {
			var held [4096]bool
			for _, m := range body(t, s.Store, id) {
				p, err := apply.Network(m, "ipv4")
				if err != nil {
					t.Fatal(err)
				}
				a := p.Addr().As4()
				first := int(a[2])<<8 | int(a[3])
				for i := range 1 << (32 - p.Bits()) {
					held[first+i] = true
				}
			}
			for i := range fed {
				if fed[i] && !held[i] {
					t.Fatalf("round %d, %s: expected it to hold 198.18.%d.%d, actual %v", round, id, i>>8, i&255, body(t, s.Store, id))
				}
			}
		}
	}
}

// Scenario: a network the address guard refuses takes no other one with it
// GIVEN two feeds, one with a network Core never publishes and one with its other half
// WHEN the sets are built with CIDR Aggregation on
// THEN the table holds the other half, and an issue names the refused one.
func TestARefusedNetworkIsNotMergedWithAnotherFeeds(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "A_v4", "0.0.0.0/8\n")
	parsed(t, s, "B_v4", "1.0.0.0/8\n")
	parsed(t, s, "A_v6", "::/65\n")
	parsed(t, s, "B_v6", "0:0:0:0:8000::/65\n")
	groups := []any{group("G", "Permit_Both", "permit", "A", "B")}
	settings := ipSettings(groups, groups)
	settings["policy/ip"] = map[string]any{"aggregate": true}
	out := build(t, s, IPInput{Settings: settings})
	for id, want := range map[string]string{"ip-set/G/ipv4": "1.0.0.0/8", "ip-set/G/ipv6": "0:0:0:0:8000::/65"} {
		want = netip.MustParsePrefix(want).String()
		if got := body(t, s.Store, id); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: expected %q, actual %q", id, want, got)
		}
	}
	if len(out.Issues) != 2 || out.Issues[0].Code != "member_refused" || out.Issues[1].Code != "member_refused" {
		t.Errorf("expected a member_refused issue for each family, actual %+v", out.Issues)
	}
}

// Scenario: what Reputation blocks does not depend on how a continent's networks are cut
// GIVEN De-Duplication, pMax and CIDR Aggregation on, a Deny continent of two networks that make a /25, and after it a feed with
// that /25 and one with an address of the other half of the /24
// WHEN the sets are built
// THEN the continent stands in for the /25, so one row of the /24 is left, which is not over the limit: the /24 is not blocked.
func TestADenyContinentStandsInForANetworkItHoldsInParts(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "A_v4", "192.0.2.0/25\n")
	parsed(t, s, "B_v4", "192.0.2.200\n")
	continent := filepath.Join(s.Folders["deny"], "pfB_Asia_v4.txt")
	touch(t, continent, "192.0.2.0/26\n192.0.2.64/26\n")
	settings := ipSettings([]any{group("A", "Deny_Both", "deny", "A"), group("B", "Deny_Both", "deny", "B")}, nil)
	settings["policy/ip"] = map[string]any{"aggregate": true, "dedup": true, "pMax": true, "pMaxLimit": int64(1)}
	wantBodies(t, s, IPInput{Settings: settings,
		GeoSets: []GeoSet{{Alias: "pfB_Asia_v4", Group: "Asia", Family: "ipv4", Action: "Deny_Both", ListClass: "deny", Path: continent, Changed: true}}},
		map[string][]string{"ip-set/Asia/ipv4": {"192.0.2.0/25"}, "ip-set/A/ipv4": {}, "ip-set/B/ipv4": {"192.0.2.200"}})
}

// Scenario: Reputation counts the rows of Deny feeds that were merged first
// GIVEN De-Duplication, a pMax limit of 3 and two feeds, the later of which holds the earlier one's addresses inside a network
// WHEN the sets are built with CIDR Aggregation on
// THEN the table holds that network and not the whole /24: unmerged, the feeds have 4 rows after De-Duplication, merged first 3.
func TestDenyFeedsAreMergedBeforeReputationCountsThem(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "A_v4", "192.0.2.5\n192.0.2.7\n")
	parsed(t, s, "B_v4", "192.0.2.4\n192.0.2.5\n192.0.2.6\n192.0.2.7\n")
	settings := ipSettings([]any{group("G", "Deny_Both", "deny", "A", "B")}, nil)
	settings["policy/ip"] = map[string]any{"aggregate": true, "dedup": true, "pMax": true, "pMaxLimit": int64(3)}
	wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/G/ipv4": {"192.0.2.4/30"}})
}

// Scenario: DNSBLIP's own entries count towards a whole /24, as a Deny feed's do
// GIVEN DNSBLIP with a Deny action and 254 addresses of a /24, which merge into 14 networks
// WHEN the sets are built with CIDR Aggregation on THEN its table holds the /24: more than 253 of its entries are in it.
func TestADenyDNSBLIPIsNotMergedBeforeItsEntriesAreCounted(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	var rows strings.Builder
	for i := range 254 {
		fmt.Fprintf(&rows, "192.0.2.%d\n", i+1)
	}
	path := filepath.Join(t.TempDir(), "DNSBLIP_v4.txt")
	touch(t, path, rows.String())
	settings := ipSettings(nil, nil)
	settings["policy/ip"] = map[string]any{"aggregate": true}
	build(t, s, IPInput{Settings: settings,
		DNSBLIP: []GeoSet{{Alias: "DNSBLIP_v4", Group: "DNSBLIP", Family: "ipv4", Action: "Deny_Both", ListClass: "deny", Path: path, Changed: true}}})
	if got, want := body(t, s.Store, "ip-set/DNSBLIP/ipv4"), []string{"192.0.2.0/24"}; !slices.Equal(got, want) {
		t.Errorf("expected %q, actual %q", want, got)
	}
}

// Scenario: the first Update after an upgrade builds every Deny list again
// GIVEN a state the package before #5132 saved, under its policy digest, whose list is not what the feed makes now
// WHEN the sets are built with no feed changed THEN the list is built from its feed again.
func TestAnUpgradeBuildsEveryDenyListAgain(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "A_v4", "192.0.2.1\n")
	settings := ipSettings([]any{group("G", "Deny_Both", "deny", "A")}, nil)
	build(t, s, IPInput{Settings: settings})
	st := s.loadState()
	st.Policy = digestOf(`dnsblip-last {Dup:false Agg:false Rep:false DRep:false PRep:false Supp:true Max:0 DMax:0 PMax:0 CC: CCWhite: CCBlack: Geo:<nil> Placeholder:} "" ""`)
	st.Deny["G.A_v4"], st.Snap["G.A_v4"] = "198.51.100.1\n", "198.51.100.1\n"
	if err := s.saveState(st); err != nil {
		t.Fatal(err)
	}
	build(t, s, IPInput{Settings: settings})
	if got, want := body(t, s.Store, "ip-set/G/ipv4"), []string{"192.0.2.1"}; !slices.Equal(got, want) {
		t.Errorf("expected %q, actual %q", want, got)
	}
}
