package update

import (
	"maps"
	"testing"
)

// Scenario Outline: a Custom Source leaves the /24 to a list of an earlier kind only if that one blocks at least the same directions (#5316)
// GIVEN a limit of 3 rows for each /24, a /24 over it, and the groups in this order, of several directions
// WHEN the sets are built with pMax, dMax or the pMax pass after dMax, De-Duplication on or off
// THEN each direction that a list blocked has the /24, and a Custom Source keeps its rows beside a list of an earlier kind that stands in for it.
func TestAReputationNetworkOfACustomListIsInAListForEveryDirection(t *testing.T) {
	t.Parallel()
	const hosts, host = "192.0.2.1\n192.0.2.2\n192.0.2.3\n192.0.2.4\n192.0.2.5\n", "192.0.2.200\n"
	net, none := []string{"192.0.2.0/24"}, []string{}
	rows := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"}
	typed := func(name, action string) any { return customOf(name, action, false) }
	resolved := func(name, action string) any { return customOf(name, action, true) }
	aliasOf := func() any {
		g := denyOf("A", "Alias_Deny")
		g["customList"], g["whoisConvert"] = "a list", false
		return g
	}
	for _, tc := range []struct {
		name   string
		groups []any
		lists  map[string]string
		want   map[string][]string
	}{
		{"typed inbound, feed outbound", []any{typed("A", "Deny_Inbound"), denyOf("B", "Deny_Outbound")},
			map[string]string{"A_custom_v4": hosts, "B_v4": host}, map[string][]string{"ip-set/A/ipv4": net, "ip-set/B/ipv4": net}},
		{"feed outbound, typed inbound", []any{denyOf("A", "Deny_Outbound"), typed("B", "Deny_Inbound")},
			map[string]string{"A_v4": host, "B_custom_v4": hosts}, map[string][]string{"ip-set/A/ipv4": net, "ip-set/B/ipv4": net}},
		{"typed inbound, resolved outbound", []any{typed("A", "Deny_Inbound"), resolved("B", "Deny_Outbound")},
			map[string]string{"A_custom_v4": hosts, "B_custom_v4": host}, map[string][]string{"ip-set/A/ipv4": net, "ip-set/B/ipv4": net}},
		{"resolved inbound, feed outbound", []any{resolved("A", "Deny_Inbound"), denyOf("B", "Deny_Outbound")},
			map[string]string{"A_custom_v4": hosts, "B_v4": host}, map[string][]string{"ip-set/A/ipv4": net, "ip-set/B/ipv4": net}},
		{"typed for both, feed inbound", []any{typed("A", "Deny_Both"), denyOf("B", "Deny_Inbound")},
			map[string]string{"A_custom_v4": hosts, "B_v4": host}, map[string][]string{"ip-set/A/ipv4": net, "ip-set/B/ipv4": net}},
		{"typed for both, feeds inbound and outbound: no one feed blocks both", []any{denyOf("A", "Deny_Inbound"), denyOf("B", "Deny_Outbound"), typed("C", "Deny_Both")},
			map[string]string{"A_v4": host, "B_v4": host, "C_custom_v4": hosts},
			map[string][]string{"ip-set/A/ipv4": net, "ip-set/B/ipv4": net, "ip-set/C/ipv4": net}},
		{"typed inbound, feed for both", []any{typed("A", "Deny_Inbound"), denyOf("B", "Deny_Both")},
			map[string]string{"A_custom_v4": hosts, "B_v4": host}, map[string][]string{"ip-set/A/ipv4": rows, "ip-set/B/ipv4": net}},
		{"typed inbound twice, feed outbound", []any{typed("A", "Deny_Inbound"), typed("B", "Deny_Inbound"), denyOf("C", "Deny_Outbound")},
			map[string]string{"A_custom_v4": hosts, "B_custom_v4": "192.0.2.9\n", "C_v4": host},
			map[string][]string{"ip-set/A/ipv4": net, "ip-set/B/ipv4": none, "ip-set/C/ipv4": net}},
		{"typed inbound, resolved inbound, feed outbound", []any{typed("A", "Deny_Inbound"), resolved("B", "Deny_Inbound"), denyOf("C", "Deny_Outbound")},
			map[string]string{"A_custom_v4": hosts, "B_custom_v4": "192.0.2.9\n", "C_v4": host},
			map[string][]string{"ip-set/A/ipv4": rows, "ip-set/B/ipv4": net, "ip-set/C/ipv4": net}},
		{"typed inbound, feed of an Alias Deny group", []any{typed("A", "Deny_Inbound"), denyOf("B", "Alias_Deny")},
			map[string]string{"A_custom_v4": hosts, "B_v4": host}, map[string][]string{"ip-set/A/ipv4": net, "ip-set/B/ipv4": net}},
		{"typed in an Alias Deny group, feed for both", []any{typed("A", "Alias_Deny"), denyOf("B", "Deny_Both")},
			map[string]string{"A_custom_v4": hosts, "B_v4": host}, map[string][]string{"ip-set/A/ipv4": net, "ip-set/B/ipv4": net}},
		{"typed beside the feed of its Alias Deny group", []any{aliasOf()},
			map[string]string{"A_v4": host, "A_custom_v4": hosts}, map[string][]string{"ip-set/A/ipv4": append(net[:1:1], rows...)}},
	} {
		for mode, policy := range reputationModes(3) {
			for _, dedup := range []bool{false, true} {
				t.Run(tc.name+", "+mode+map[bool]string{false: "", true: ", De-Duplication"}[dedup], func(t *testing.T) {
					t.Parallel()
					s := ipTree(t)
					s.Geo = noCountry
					for name, text := range tc.lists {
						parsed(t, s, name, text)
					}
					settings := ipSettings(tc.groups, nil)
					settings["policy/ip"] = maps.Clone(policy)
					settings["policy/ip"]["dedup"] = dedup
					wantBodies(t, s, IPInput{Settings: settings}, tc.want)
				})
			}
		}
	}
}
