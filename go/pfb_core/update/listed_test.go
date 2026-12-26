package update

import "testing"

// Scenario (#4300): the last Update may have published a list that the settings have no more, and a feed can have the name that a Custom List would.
func TestListKind(t *testing.T) {
	kind := ListKind(map[string]map[string]any{"feeds/ipv4": {"groups": []any{
		map[string]any{"name": "A", "customList": "", "entries": []any{map[string]any{"header": "A_custom"}, map[string]any{"header": "Land", "kind": "country"}}},
		map[string]any{"name": "B", "customList": "", "whoisConvert": true},
		map[string]any{"name": "C", "customList": "192.0.2.1", "action": "Disabled"},
	}}})
	for name, want := range map[string]string{"A_custom_v4": KindFeed, "Land_v4": KindGeoIP, "B_custom_v4": KindResolved, "C_custom_v4": KindCustom,
		"Deleted_custom_v4": KindCustom, "Deleted_v4": KindFeed, "DNSBLIP_v4": KindDNSBL} {
		if got := kind(name); got != want {
			t.Errorf("%s is %s, want %s", name, got, want)
		}
	}
}
