package ipset

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// A network wider than a /24 is no row of the /24 it starts in: whatever replaces the rows of that /24 by one leaves it as it is,
// and no pass makes a list match fewer addresses (issue #5128).

// hosts is the addresses net.1 to net.n, one for each row.
func hosts(net string, n int) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, "%s.%d\n", net, i)
	}
	return b.String()
}

func noCountry(string) string { return "" }

func wantRows(t *testing.T, what string, want, got []string) {
	t.Helper()
	if want, got = sortUniq(want), sortUniq(got); !slices.Equal(want, got) {
		t.Errorf("%s: expected %q, actual %q", what, want, got)
	}
}

// Scenario: more than 253 rows of a /24 become one row
// GIVEN a feed with 254 hosts of 10.0.0.0/24, rows of 24 bits and more there, and wider networks that start there
// WHEN De-Duplication alone is on
// THEN the hosts and the rows inside the /24 are replaced by it, and the wider networks stay.
func TestAFull24KeepsAWiderNetworkThatStartsInIt(t *testing.T) {
	got := Preprocess(hosts("10.0.0", 254)+"10.0.0.7/24\n10.0.0.128/25\n10.0.0.0/22\n10.0.0.9/8\n192.0.2.1\n", PrepIn{Dup: true})
	wantRows(t, "members", []string{"10.0.0.0/22", "10.0.0.9/8", "10.0.0.0/24", "192.0.2.1"}, got.Members)
}

// WHEN wider networks alone are more than 253 rows of a /24 THEN the feed still holds them.
func TestAFull24OfWiderNetworksAloneKeepsThem(t *testing.T) {
	got := Preprocess(strings.Repeat("10.0.0.0/22\n", 254)+"192.0.2.1\n", PrepIn{Dup: true})
	for _, want := range []string{"10.0.0.0/22", "192.0.2.1"} {
		if !slices.Contains(got.Members, want) {
			t.Errorf("members: expected %q among them, actual %q", want, sortUniq(got.Members))
		}
	}
}

// Scenario: a feed's own Reputation replaces the rows of a /24 over the limit
// GIVEN a limit of 2, a /24 with 2 hosts and a wider network that starts in it, which is one row of the count
// WHEN the country action is block THEN the hosts become the /24 and the wider network stays.
func TestAFeedsReputationKeepsAWiderNetwork(t *testing.T) {
	got := Preprocess("10.0.0.1\n10.0.0.2\n10.0.0.0/22\n", PrepIn{Rep: true, Reputation: Reputation{Max: 2, CCBlack: "block", Geo: noCountry}})
	wantRows(t, "members", []string{"10.0.0.0/22", "10.0.0.0/24"}, got.Members)
}

// Scenario Outline: the recompute replaces the rows of a /24 over the limit, with De-Duplication on and off
// GIVEN a limit of 2, a wider network in the first list and hosts of the /24 it starts in, in an inbound and an outbound list
// WHEN the rows become the /24 THEN the wider network stays in its list, and the masterfile holds what the lists do.
func TestTheRecomputeKeepsAWiderNetwork(t *testing.T) {
	for _, mode := range []RepMode{RepDMax, RepPMax} {
		for _, dedup := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, dedup %t", mode, dedup), func(t *testing.T) {
				out := Recompute(RecomputeIn{Family: V4, Dedup: dedup, Mode: mode, Rep: Reputation{Max: 2, CCBlack: "block", Geo: noCountry}, Feeds: []Feed{
					{Name: "A_v4", Text: "10.0.0.0/22\n", Scope: Scope{Ingress: true}},
					{Name: "B_v4", Text: "10.0.0.1\n10.0.0.2\n10.0.0.0/23\n", Scope: Scope{Egress: true}},
				}})
				wantRows(t, "A_v4", []string{"10.0.0.0/22"}, out.Lists[0].Lines)
				wantRows(t, "B_v4", []string{"10.0.0.0/23", "10.0.0.0/24"}, out.Lists[1].Lines)
				if dedup {
					wantRows(t, "masterfile", masterOf(out.Lists), out.Master)
				}
			})
		}
	}
}

// WHEN a /24 over the limit is in a country the administrator exempts THEN the match list names the rows inside it alone, and
// the deny list keeps them and the wider network.
func TestAMatchListOfAnExempt24HoldsNoWiderNetwork(t *testing.T) {
	const text = "10.0.0.1\n10.0.0.2\n10.0.0.0/22\n"
	rows := []string{"10.0.0.1", "10.0.0.2", "10.0.0.0/22"}
	match := []string{"10.0.0.0/24", "!10.0.0.1", "!10.0.0.2"}
	rep := Reputation{Max: 2, CC: "US", CCWhite: "match", CCBlack: "match", Geo: func(string) string { return "US" }}
	pre := Preprocess(text, PrepIn{Rep: true, Reputation: rep})
	wantRows(t, "the feed's members", rows, pre.Members)
	wantRows(t, "the feed's match list", match, pre.Match)
	exempt := Recompute(RecomputeIn{Family: V4, Mode: RepDMax, Rep: rep, Feeds: []Feed{{Name: "A_v4", Text: text}}})
	wantRows(t, "A_v4, exempt", rows, exempt.Lists[0].Lines)
	wantRows(t, "the exempt match list", match, exempt.MatchExempt)
	rep.Geo = noCountry
	outside := Recompute(RecomputeIn{Family: V4, Mode: RepDMax, Rep: rep, Feeds: []Feed{{Name: "A_v4", Text: text}}})
	wantRows(t, "A_v4, match", rows, outside.Lists[0].Lines)
	if len(outside.MatchRep) != 1 {
		t.Fatalf("match lists: expected one, actual %+v", outside.MatchRep)
	}
	wantRows(t, "A_v4's match list", match, outside.MatchRep[0].Lines)
}

// Scenario: the legacy pMax pass replaces the rows of a /24 over the limit
// GIVEN a limit of 2 and lists with hosts of a /24 and a wider network that starts in it
// WHEN the pass runs THEN the first list with a host holds the /24, the wider network stays, in the masterfile too.
func TestPMaxKeepsAWiderNetwork(t *testing.T) {
	deny := []Feed{{Name: "A_v4", Text: "10.0.0.0/22\n"}, {Name: "B_v4", Text: "10.0.0.1\n10.0.0.2\n10.0.0.0/23\n"}}
	out := PMax(deny, masterOf(listsOf(deny)), 2, "", true)
	wantRows(t, "A_v4", []string{"10.0.0.0/22"}, out.Lists[0].Lines)
	wantRows(t, "B_v4", []string{"10.0.0.0/23", "10.0.0.0/24"}, out.Lists[1].Lines)
	wantRows(t, "masterfile", masterOf(out.Lists), out.Master)
}

// WHEN wider networks alone are over the limit of a /24 THEN pMax changes neither the lists nor the masterfile.
func TestPMaxOverWiderNetworksAloneChangesNothing(t *testing.T) {
	deny := []Feed{{Name: "A_v4", Text: "10.0.0.0/22\n192.0.2.1\n"}, {Name: "B_v4", Text: "10.0.0.0/21\n"}, {Name: "C_v4", Text: "10.0.0.0/20\n"}}
	master := masterOf(listsOf(deny))
	out := PMax(deny, master, 2, "", true)
	for i, l := range listsOf(deny) {
		wantRows(t, l.Name, l.Lines, out.Lists[i].Lines)
	}
	wantRows(t, "masterfile", master, out.Master)
}

func listsOf(feeds []Feed) []List {
	lists := make([]List, len(feeds))
	for i, f := range feeds {
		lists[i] = List{f.Name, textRows(f.Text)}
	}
	return lists
}

// masterOf is the masterfile of lists.
func masterOf(lists []List) []string {
	var rows []string
	for _, l := range lists {
		for _, r := range l.Lines {
			rows = append(rows, l.Name+" "+r)
		}
	}
	return rows
}

// matched is the addresses of 10.0.0.0/20 a list matches.
type matched [4096]bool

func (m *matched) add(t *testing.T, rows []string) {
	t.Helper()
	for _, r := range rows {
		if !strings.Contains(r, "/") {
			r += "/32"
		}
		p, err := netip.ParsePrefix(r)
		if err != nil {
			t.Fatalf("a row that is no network: %v", err)
		}
		a := p.Masked().Addr().As4()
		first := int(a[2])<<8 | int(a[3])
		for i := range 1 << (32 - p.Bits()) {
			m[first+i] = true
		}
	}
}

// randomList is up to 12 rows of 10.0.0.0/20, hosts and networks of 20 to 31 bits, some with host bits set, most of them in the
// first three /24s. With full, one /24 has 254 hosts more.
func randomList(r *rand.Rand, full bool) string {
	var b strings.Builder
	for range r.IntN(13) {
		third, last := r.IntN(3), r.IntN(256)
		if r.IntN(4) == 0 {
			third = r.IntN(16)
		}
		if r.IntN(2) == 0 {
			last = 0
		}
		switch r.IntN(4) {
		case 0:
			fmt.Fprintf(&b, "10.0.%d.%d/%d\n", third, last, 20+r.IntN(4))
		case 1:
			fmt.Fprintf(&b, "10.0.%d.%d/%d\n", third, last, 24+r.IntN(8))
		default:
			fmt.Fprintf(&b, "10.0.%d.%d\n", third, last)
		}
	}
	if full {
		b.WriteString(hosts(fmt.Sprintf("10.0.%d", r.IntN(3)), 254))
	}
	return b.String()
}

// Scenario Outline: no pass that replaces the rows of a /24 makes a list match fewer addresses
// GIVEN random lists, scopes, limits and countries from fixed seeds
// WHEN a pass runs
// THEN every address a list matched is matched by it or by a list that blocks at least as much, and the masterfile holds what the
// lists do.
func TestNoPassMakesAListMatchFewerAddresses(t *testing.T) {
	half := func(key string) string { // the /24s with an odd third octet are in an exempt country
		if strings.ContainsAny(key[len(key)-1:], "13579") {
			return "US"
		}
		return ""
	}
	prep := func(in PrepIn) func(*testing.T, *rand.Rand, []Feed, Reputation) []List {
		return func(_ *testing.T, _ *rand.Rand, feeds []Feed, rep Reputation) []List {
			in.Reputation = rep
			lists := make([]List, len(feeds))
			for i, f := range feeds {
				lists[i] = List{f.Name, Preprocess(f.Text, in).Members}
			}
			return lists
		}
	}
	recompute := func(mode RepMode) func(*testing.T, *rand.Rand, []Feed, Reputation) []List {
		return func(t *testing.T, r *rand.Rand, feeds []Feed, rep Reputation) []List {
			in := RecomputeIn{Family: V4, Feeds: feeds, Dedup: r.IntN(2) == 0, Mode: mode, Rep: rep}
			out := Recompute(in)
			if in.Dedup {
				wantRows(t, "masterfile", masterOf(out.Lists), out.Master)
			}
			return out.Lists
		}
	}
	for _, pass := range []struct {
		name string
		full bool
		run  func(*testing.T, *rand.Rand, []Feed, Reputation) []List
	}{
		{"full /24", true, prep(PrepIn{Dup: true})},
		{"full /24 and CIDR Aggregation", true, prep(PrepIn{Agg: true})},
		{"a feed's Reputation", false, prep(PrepIn{Rep: true})},
		{"a feed's Reputation after CIDR Aggregation", false, prep(PrepIn{Agg: true, Rep: true})},
		{"dMax", false, recompute(RepDMax)},
		{"pMax", false, recompute(RepPMax)},
		{"the legacy pMax pass", false, func(t *testing.T, r *rand.Rand, feeds []Feed, rep Reputation) []List {
			out := PMax(feeds, masterOf(listsOf(feeds)), rep.Max, "", r.IntN(2) == 0)
			wantRows(t, "masterfile", masterOf(out.Lists), out.Master)
			return out.Lists
		}},
	} {
		t.Run(pass.name, func(t *testing.T) {
			scopes := []Scope{{Ingress: true}, {Egress: true}, {Ingress: true, Egress: true}, {Group: "1"}}
			for seed := range uint64(300) {
				r := rand.New(rand.NewPCG(5128, seed))
				feeds := make([]Feed, 1+r.IntN(4))
				for i := range feeds {
					feeds[i] = Feed{Name: string(rune('A'+i)) + "_v4", Text: randomList(r, pass.full), Scope: scopes[r.IntN(len(scopes))]}
				}
				rep := Reputation{Max: 1 + r.IntN(4), CC: "US", CCWhite: "match", CCBlack: "block", Geo: half}
				lists := pass.run(t, r, feeds, rep)
				for _, f := range feeds {
					var before, after matched
					before.add(t, textRows(f.Text))
					for j, l := range lists {
						if feeds[j].Scope.covers(f.Scope) {
							after.add(t, l.Lines)
						}
					}
					for a := range before {
						if before[a] && !after[a] {
							t.Fatalf("seed %d: 10.0.%d.%d was matched by %s = %q and no longer is: expected no address lost, actual lists %q (limit %d)",
								seed, a>>8, a&255, f.Name, sortUniq(textRows(f.Text)), lists, rep.Max)
						}
					}
				}
				if t.Failed() {
					t.Fatalf("seed %d: feeds %+v", seed, feeds)
				}
			}
		})
	}
}
