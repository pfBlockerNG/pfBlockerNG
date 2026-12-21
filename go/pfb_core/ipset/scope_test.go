package ipset

import (
	"slices"
	"testing"
)

// WHEN an inbound and an outbound list hold a row THEN the closing check reports no repeated row; WHEN two inbound lists hold
// another one, which the dedup should have left in the first alone, THEN it still reports that one, and only it (#5119).
func TestTheClosingCheckReportsARowRepeatedForOneDirectionOnly(t *testing.T) {
	in, out := Scope{Ingress: true}, Scope{Egress: true}
	got := Closing(ClosingIn{Dedup: true, Deny: []Feed{
		{Name: "A_v4", Text: "192.0.2.1\n192.0.2.2\n", Scope: in},
		{Name: "B_v4", Text: "192.0.2.1\n", Scope: out},
		{Name: "C_v4", Text: "192.0.2.2\n", Scope: in},
	}, Master: []string{"A_v4 192.0.2.1", "A_v4 192.0.2.2", "B_v4 192.0.2.1", "C_v4 192.0.2.2"}}).Sanity
	if want := []string{"192.0.2.2"}; !got.Passed || !slices.Equal(got.DupDeny, want) || !slices.Equal(got.DupMaster, want) {
		t.Errorf("expected a pass with %q repeated in both, actual %+v", want, got)
	}
}

// WHEN two inbound and two outbound lists hold one row THEN the closing check names it once, not once for each direction (#5119).
func TestTheClosingCheckNamesARowRepeatedInTwoDirectionsOnce(t *testing.T) {
	in, out := Scope{Ingress: true}, Scope{Egress: true}
	const row = "192.0.2.1"
	got := Closing(ClosingIn{Dedup: true, Deny: []Feed{{Name: "A_v4", Text: row, Scope: in}, {Name: "B_v4", Text: row, Scope: out},
		{Name: "C_v4", Text: row, Scope: in}, {Name: "D_v4", Text: row, Scope: out}},
		Master: []string{"A_v4 " + row, "B_v4 " + row, "C_v4 " + row, "D_v4 " + row}}).Sanity
	if want := []string{row}; !slices.Equal(got.DupDeny, want) || !slices.Equal(got.DupMaster, want) {
		t.Errorf("expected %q repeated in both, actual %+v", want, got)
	}
}

// Which rows count towards the /24's limit with De-Duplication on (#5119): a row two lists hold for two directions counts once, a
// row one list holds twice counts twice, as it always did, and so does a total-range row, which the dedup never drops, in lists of
// one direction.
func TestTheRowsThatCountTowardsAReputationLimit(t *testing.T) {
	in, out := Scope{Ingress: true}, Scope{Egress: true}
	for _, tc := range []struct {
		name  string
		max   int
		feeds []Feed
		want  [][]string
	}{
		{"one row in two directions", 1, []Feed{{Name: "A_v4", Text: "198.51.100.1\n", Scope: in}, {Name: "B_v4", Text: "198.51.100.1\n", Scope: out}},
			[][]string{{"198.51.100.1"}, {"198.51.100.1"}}},
		{"one row twice in one list", 1, []Feed{{Name: "A_v4", Text: "198.51.100.1\n198.51.100.1\n", Scope: in}, {Name: "B_v4", Text: "203.0.113.1\n", Scope: out}},
			[][]string{{"198.51.100.0/24"}, {"203.0.113.1"}}},
		{"the total range in two lists of one direction", 2, []Feed{{Name: "A_v4", Text: "0.0.0.0/0\n0.0.0.1\n", Scope: in}, {Name: "B_v4", Text: "0.0.0.0/0\n", Scope: in}},
			[][]string{{"0.0.0.0/0", "0.0.0.0/24"}, {"0.0.0.0/0"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := Recompute(RecomputeIn{Family: V4, Dedup: true, Mode: RepPMax, Rep: Reputation{Max: tc.max}, Feeds: tc.feeds})
			pmax := PMax(tc.feeds, nil, tc.max, "", true)
			for i, want := range tc.want {
				if got := rec.Lists[i].Lines; !slices.Equal(got, want) {
					t.Errorf("Recompute, %s: expected %q, actual %q", tc.feeds[i].Name, want, got)
				}
				if got := pmax.Lists[i].Lines; !slices.Equal(got, want) {
					t.Errorf("PMax, %s: expected %q, actual %q", tc.feeds[i].Name, want, got)
				}
			}
		})
	}
}

// Which lists a list stands in for (#5119, #5214). A list whose table did not load has a group and directions: it stands in for its own
// group alone, and a list whose table loaded for it, as for any other list of those directions.
func TestTheListsThatAListStandsInFor(t *testing.T) {
	both, in := Scope{Ingress: true, Egress: true}, Scope{Ingress: true}
	alias, refused, refusedIn, other := Scope{Group: "1"}, Scope{Ingress: true, Egress: true, Group: "2"}, Scope{Ingress: true, Group: "3"}, Scope{Ingress: true, Egress: true, Group: "4"}
	all := []Scope{{}, both, in, alias, refused, refusedIn, other}
	for _, tc := range []struct {
		scope Scope
		want  []Scope
	}{
		{Scope{}, []Scope{{}}}, {both, []Scope{{}, both, in, refused, refusedIn, other}}, {in, []Scope{{}, in, refusedIn}},
		{alias, []Scope{alias}}, {refused, []Scope{refused}}, {refusedIn, []Scope{refusedIn}},
	} {
		var got []Scope
		for _, o := range all {
			if tc.scope.covers(o) {
				got = append(got, o)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%+v stands in for %+v, want %+v", tc.scope, got, tc.want)
		}
	}
}
