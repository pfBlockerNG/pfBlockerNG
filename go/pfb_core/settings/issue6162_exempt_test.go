package settings

import (
	"fmt"
	"reflect"
	"testing"
)

// Only an IP group can be Exempt: what a country or a DNSBL list blocks, no Exempt group opens or holds (issue #6162).
func TestOnlyAnIPGroupCanBeExempt(t *testing.T) {
	st := sharedStore(t)
	for _, id := range []string{"feeds/ipv4", "feeds/ipv6"} {
		if errs := saveShared(t, st, id, `{"groups": [{"name": "Free", "action": "Exempt"}]}`); errs != nil {
			t.Errorf("%s: expected an Exempt group to be saved, actual %v", id, errs)
		}
	}
	if got := saveShared(t, st, "feeds/dnsbl", `{"groups": [{"name": "Free", "action": "Exempt"}]}`); !reflect.DeepEqual(got, []string{"groups[0].action not_allowed"}) {
		t.Errorf("a DNSBL group: expected a refusal of its action, actual %v", got)
	}
	if got := saveShared(t, st, "policy/dnsbl", `{"dnsblIpAction": "Exempt"}`); !reflect.DeepEqual(got, []string{"dnsblIpAction not_allowed"}) {
		t.Errorf("the DNSBL IPs: expected a refusal, actual %v", got)
	}
	for _, f := range productionField(t, "feeds/geoip", "groups").Items {
		if f.Name == "action" && len(f.Enum) != len(ipActions) {
			t.Errorf("a continent: expected the actions %v, actual %v", ipActions, f.Enum)
		}
	}
}

func productionField(t *testing.T, projection, name string) Field {
	t.Helper()
	for _, p := range Production().Projections {
		for _, f := range p.Fields {
			if p.ID == projection && f.Name == name {
				return f
			}
		}
	}
	t.Fatalf("no field %s of %s", name, projection)
	return Field{}
}

// Scenario Outline: the size of what is typed for an Exempt group (issue #6162)
// GIVEN a Custom Source in an Exempt group, or in a Deny group
// WHEN its text is saved
// THEN each line of an Exempt one that has a network outside /8 to /32, or /32 to /128 for IPv6, is refused, and no line of the other.
func TestAnExemptCustomSourceHasNoNetworkOutsideTheSizeLimits(t *testing.T) {
	const refused = "feeds[0].text typed_exempt_size"
	for _, c := range []struct {
		projection, action, text string
		want                     []string
	}{
		{"feeds/ipv4", "Exempt", "# mine\n10.0.0.0/8 # lab\n192.0.2.1\n192.0.2.1-192.0.2.9\n16.0.0.0-16.255.255.255", nil},
		{"feeds/ipv4", "Exempt", "10.0.0.0/7\n0.0.0.0/0\n16.0.0.0-17.255.255.255", []string{refused, refused, refused}},
		{"feeds/ipv6", "Exempt", "2001:db8::/32\n2001:db8::1\n2001:db8::1/128", nil},
		{"feeds/ipv6", "Exempt", "2a00::/31", []string{refused}},
		{"feeds/ipv4", "Deny_Both", "10.0.0.0/7", nil},
	} {
		value := fmt.Sprintf(`{"feeds": [%s], "groups": [{"name": "G", "action": %q, "entries": [{"ref": %q}]}]}`,
			feedJSON(typed, "Mine", fmt.Sprintf(`, "typed": true, "text": %q`, c.text)), c.action, typed)
		if got := saveShared(t, sharedStore(t), c.projection, value); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %s %q: expected %v, actual %v", c.projection, c.action, c.text, c.want, got)
		}
	}
}

// Scenario: a Custom Source of before
// GIVEN one whose text has a network that is too wide, and a line that nothing can use, in a Deny group
// WHEN the group becomes Exempt THEN the network alone is refused; and once it is stored so, another change is not refused for it.
func TestATextOfBeforeIsCheckedWhenItBecomesExempt(t *testing.T) {
	st := sharedStore(t)
	value := func(action string) string {
		return fmt.Sprintf(`{"feeds": [%s], "groups": [{"name": "G", "action": %q, "entries": [{"ref": %q}]}]}`,
			feedJSON(typed, "Mine", `, "typed": true, "text": "10.0.0.0/7"`), action, typed)
	}
	if errs := saveShared(t, st, "feeds/ipv4", value("Deny_Both")); errs != nil {
		t.Fatal(errs)
	}
	values, err := st.GetClear("feeds/ipv4")
	if err != nil {
		t.Fatal(err)
	}
	items(values, "feeds")[0]["text"] = "nonsense\n10.0.0.0/7"
	stores(t, st, map[string]map[string]any{"feeds/ipv4": values})
	toExempt := `{"groups": [{"name": "G", "action": "Exempt"}]}`
	if got, want := saveShared(t, st, "feeds/ipv4", toExempt), []string{"feeds[0].text typed_exempt_size"}; !reflect.DeepEqual(got, want) {
		t.Errorf("the group becomes Exempt: expected %v, actual %v", want, got)
	}
	items(values, "groups")[0]["action"] = "Exempt"
	stores(t, st, map[string]map[string]any{"feeds/ipv4": values})
	if got := saveShared(t, st, "feeds/ipv4", `{"feeds": [{"id": "`+typed+`", "name": "Renamed"}]}`); got != nil {
		t.Errorf("a new name for the stored source: expected no refusal, actual %v", got)
	}
}

// Scenario: a store from before the Exempt groups (issue #6162)
// GIVEN a standalone Core whose store holds the Suppression lists, the ingest settings by their old names, and a group's CIDR limit by its own
// WHEN it opens
// THEN the old settings are gone, and the group keeps its limit under the new name.
func TestOpenDropsTheSuppressionSettingsAndKeepsAGroupsLimit(t *testing.T) {
	dir := writeStore(t, `{"format":1,"revision":2,"projections":{`+
		`"ingest":{"values":{"suppression":false,"suppressionCidrV4":8,"suppressionCidrV6":32}},`+
		`"policy/ip":{"values":{"dedup":true,"suppressionV4":[{"cidr":"10.0.0.0/8"}],"suppressionV6":[]}},`+
		`"feeds/ipv4":{"values":{"feeds":[],"groups":[{"name":"One","action":"Deny_Both","suppressionCidr":24}]}}}}`)
	st, err := Open(dir, Production())
	if err != nil {
		t.Fatalf("Open of a store from before: %v", err)
	}
	got := get(t, st)
	for id, gone := range map[string][]string{"ingest": {"suppression", "suppressionCidrV4", "suppressionCidrV6"}, "policy/ip": {"suppressionV4", "suppressionV6"}} {
		for _, name := range gone {
			if v, ok := projection(t, got, id).Value[name]; ok {
				t.Errorf("%s still holds %s: %v", id, name, v)
			}
		}
	}
	if g := items(projection(t, got, "feeds/ipv4").Value, "groups")[0]; g["cidrLimit"] != int64(24) {
		t.Errorf("expected the limit 24 under its new name, actual %v", g)
	}
}
