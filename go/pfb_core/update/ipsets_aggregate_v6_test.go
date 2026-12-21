package update

import (
	"slices"
	"testing"
)

// Scenario Outline: the combined IPv6 lists are merged, whatever CIDR Aggregation is (issue #5130)
// GIVEN a class with two IPv6 groups that hold one half of a network each, and a row Core does not publish
// WHEN the sets are built with the combined list of the class
// THEN the combined list holds the network, and an issue names the row it leaves out
// AND each group's set holds its own half, merged with CIDR Aggregation on (issue #5132).
func TestTheCombinedIPv6ListsAreMerged(t *testing.T) {
	t.Parallel()
	for _, agg := range []bool{false, true} {
		for class, action := range map[string]string{"deny": "Deny_Both", "permit": "Permit_Both", "match": "Match_Both", "native": "Alias_Native"} {
			s := ipTree(t)
			parsed(t, s, "A_v6", "2001:db8::1\n2001:db8::/65\n")
			parsed(t, s, "B_v6", "2001:db8:0:0:8000::/65\n2001:db8::/0\n")
			settings := ipSettings(nil, []any{group("A", action, class, "A"), group("B", action, class, "B")})
			settings["policy/ip"] = map[string]any{"aggregate": agg, "aggregates": []any{map[string]any{"class": class}}}
			id := "ip-aggregate/" + class + "/ipv6"
			out := build(t, s, IPInput{Settings: settings})
			own := []string{"2001:db8::/65", "2001:db8::1"}
			if agg {
				own = own[:1]
			}
			for id, want := range map[string][]string{id: {"2001:db8::/64"}, "ip-set/A/ipv6": own,
				"ip-set/B/ipv6": {"2001:db8:0:0:8000::/65"}} {
				if got := body(t, s.Store, id); !slices.Equal(got, want) {
					t.Errorf("CIDR Aggregation %v, %s: expected %q, actual %q", agg, id, want, got)
				}
			}
			const msg = `1 rows are left out, being no address or prefix Core publishes, the first "2001:db8::/0"`
			n := 0
			for _, i := range out.Issues {
				if i.Resource == id && i.Code == "member_refused" && i.Message == msg {
					n++
				}
			}
			if n != 1 {
				t.Errorf("CIDR Aggregation %v, %s: expected one issue %q, actual %+v", agg, id, msg, out.Issues)
			}
		}
	}
}
