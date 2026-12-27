package update

import (
	"net/netip"
	"path/filepath"
	"testing"
)

// Scenario (#4300): a list is told by what the settings say of its name, and by the name for one that they have no more: only an earlier
// version published a list <group>_custom_v4 of what is typed, and a feed can have such a name too.
func TestListKind(t *testing.T) {
	kind := ListKind(map[string]map[string]any{"feeds/ipv4": {"feeds": []any{sharedFeed("id-a", "A"), sharedFeed("id-c", "C_custom"), typedFeed("id-m", "Mine", "192.0.2.1"), typedFeed("id-n", "Names", "www.example.com")},
		"groups": []any{uses("Off", "Disabled", "deny", "id-a", local("country", "NL", "Holland"), local("asn", "AS64500", "Example"))}}})
	for name, want := range map[string]string{"A_v4": KindFeed, "C_custom_v4": KindFeed, "Mine_v4": KindCustom, "Names_v4": KindResolved, "Holland_v4": KindGeoIP, "Example_v4": KindFeed,
		"Deleted_custom_v4": KindCustom, "Deleted_v4": KindFeed, "DNSBLIP_v4": KindDNSBL} {
		if got := kind(name); got != want {
			t.Errorf("%s is %s, want %s", name, got, want)
		}
	}
}

// GIVEN a feed with a wide network in a group whose CIDR limit cuts it WHEN an address outside of what is left is suppressed
// THEN the feed is not said to have it.
func TestTheSuppressedListsKnowTheCIDRLimit(t *testing.T) {
	dir := t.TempDir()
	touch(t, filepath.Join(dir, "id-a.parsed.ip"), "10.0.0.0/8\n")
	for limit, want := range map[int64]int{0: 1, 24: 0} {
		group := uses("One", "Deny_Both", "deny", "id-a")
		group["suppressionCidr"] = limit
		settings := shared([]any{sharedFeed("id-a", "A")}, []any{group})
		settings["policy/ip"] = map[string]any{"suppressionV4": []any{map[string]any{"cidr": "10.1.1.0/24"}}}
		addr := netip.MustParseAddr("10.1.1.1")
		got, err := SuppressedLists(t.Context(), settings, dir, map[string]bool{"pfB_One_v4": true}, []netip.Addr{addr})
		if err != nil || len(got[addr]) != want {
			t.Errorf("limit %d: %+v, %v; want %d lists", limit, got, err, want)
		}
	}
}
