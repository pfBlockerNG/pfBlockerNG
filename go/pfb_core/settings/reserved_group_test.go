package settings

import (
	"fmt"
	"strings"
	"testing"
)

// reservedGroupNames are the IP group names whose alias pfB_<name>_v4/_v6 pfBlockerNG builds itself: DNSBL-IP and the nine
// GeoIP continents.
var reservedGroupNames = []string{"DNSBLIP", "Top", "Africa", "Antarctica", "Asia", "Europe", "NAmerica", "Oceania", "SAmerica", "PS"}

// Issue #4593: an IPv4 or IPv6 group named DNSBLIP or after a continent would publish the set and alias pfBlockerNG builds
// for DNSBL-IP or that continent, so a save cannot add one.
func TestASaveRefusesAnIPGroupNamedAfterAnAliasPfBlockerNGBuilds(t *testing.T) {
	for _, kind := range []string{"ipv4", "ipv6"} {
		for _, name := range reservedGroupNames {
			st, _ := initialized(t)
			text := fmt.Sprintf(`{"feeds/%s": {"groups": [{"name": %q}]}}`, kind, name)
			_, err := st.Save(t.Context(), 1, changes(t, text))
			if err == nil || !strings.Contains(err.Error(), "feeds/"+kind+".groups[0].name") || !strings.Contains(err.Error(), "is reserved") {
				t.Errorf("Save(%s) = %v, want the group name refused", text, err)
			}
		}
	}
}

// A DNSBL group's alias is DNSBL_<name>, so DNSBLIP is free there, and an ordinary IP group name is unaffected.
func TestASaveAcceptsDNSBLIPForADNSBLGroupAndAnOrdinaryIPGroupName(t *testing.T) {
	for _, text := range []string{`{"feeds/dnsbl": {"groups": [{"name": "DNSBLIP"}]}}`, `{"feeds/ipv4": {"groups": [{"name": "Abuse"}]}}`,
		`{"feeds/ipv4": {"groups": [{"name": "Asian"}]}}`, `{"feeds/ipv4": {"groups": [{"name": "asia"}]}}`} {
		st, _ := initialized(t)
		if _, err := st.Save(t.Context(), 1, changes(t, text)); err != nil {
			t.Errorf("Save(%s) = %v, want it accepted", text, err)
		}
	}
}

// A group stored under such a name before the rule still loads and keeps its name: refusing it would leave Core unable to
// read its settings. A save that sends it back is admitted; renaming a stored group to a reserved name is an add, refused.
func TestAStoredIPGroupWithAReservedNameStillLoadsAndSaves(t *testing.T) {
	stored := func() *Store {
		f := newFakeAdapter(t, jsonOf(t, map[string]any{"version": 1, "revision": 7, "settings": map[string]any{
			"feeds/ipv4": map[string]any{"groups": []any{map[string]any{"name": "Asia", "action": "Deny_Inbound"}}}}}))
		return loadFake(t, f, 0)
	}
	st := stored()
	if name := projection(t, get(t, st), "feeds/ipv4").Value["groups"].([]any)[0].(map[string]any)["name"]; name != "Asia" {
		t.Errorf("the stored group loaded as %v, want Asia", name)
	}
	kept := `{"feeds/ipv4": {"groups": [{"name": "Asia", "action": "Deny_Both"}, {"name": "Abuse"}]}}`
	if _, err := st.Save(t.Context(), 7, changes(t, kept)); err != nil {
		t.Errorf("Save(%s) = %v, want the stored group admitted", kept, err)
	}
	renamed := `{"feeds/ipv4": {"groups": [{"name": "DNSBLIP", "action": "Deny_Inbound"}]}}`
	if _, err := stored().Save(t.Context(), 7, changes(t, renamed)); err == nil || !strings.Contains(err.Error(), "is reserved") {
		t.Errorf("Save(%s) = %v, want the rename refused", renamed, err)
	}
}
