package settings

import (
	"errors"
	"strings"
	"testing"
)

// The Kill States options of #4931: policy/ip's killStates, and the statesRemoval of each IP group and GeoIP continent.

// adapterSettings is a backend's answer as pfSense's adapter gives it, which holds neither option: one group a family and
// every continent.
func adapterSettings() map[string]any {
	continents := []any{}
	for _, name := range geoipContinents {
		continents = append(continents, map[string]any{"name": name, "action": "Deny_Both", "listClass": "deny", "countriesV4": []any{}, "countriesV6": []any{}})
	}
	family := func(text string) map[string]any {
		return map[string]any{"feeds": []any{map[string]any{"id": typed, "name": "Abuse_custom", "typed": true, "text": text}},
			"groups": []any{map[string]any{"name": "Abuse", "action": "Deny_Inbound", "listClass": "deny",
				"entries": []any{map[string]any{"ref": typed}}}}}
	}
	return map[string]any{"policy/ip": map[string]any{"dedup": true}, "feeds/ipv4": family("192.0.2.1"),
		"feeds/ipv6": family("2001:db8::1"), "feeds/geoip": map[string]any{"groups": continents}}
}

// adapterFields is value without the options at their defaults, which the adapter and its fixtures do not have.
func adapterFields(id string, value map[string]any) map[string]any {
	return withoutKillOptions(map[string]map[string]any{id: value})[id]
}

func killOptions(t *testing.T, st *Store) (kill any, removal []any) {
	t.Helper()
	p, err := st.GetClear("policy/ip")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"feeds/ipv4", "feeds/ipv6", "feeds/geoip"} {
		v, err := st.GetClear(id)
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range v["groups"].([]any) {
			removal = append(removal, g.(map[string]any)["statesRemoval"])
		}
	}
	return p["killStates"], removal
}

// A backend that leaves the options out has Kill States off and States Removal on.
func TestTheKillStatesOptionsABackendLeavesOutAreTheirDefaults(t *testing.T) {
	f := newFakeAdapter(t, jsonOf(t, map[string]any{"version": 1, "revision": 7, "settings": adapterSettings()}))
	kill, removal := killOptions(t, loadFake(t, f, 0))
	if kill != false || len(removal) != 2+len(geoipContinents) {
		t.Errorf("killStates = %v with %d lists, want false and each list", kill, len(removal))
	}
	for i, r := range removal {
		if r != true {
			t.Errorf("list %d: statesRemoval = %v, want true", i, r)
		}
	}
}

// Both options are stored and read back; DNSBL groups have none, and neither takes anything but a bool.
func TestTheKillStatesOptionsAreSavedAndReadBack(t *testing.T) {
	st, dir := initialized(t)
	groups := strings.ReplaceAll(jsonOf(t, adapterSettings()["feeds/geoip"]), `"name":"pfB_Asia"`, `"name":"pfB_Asia","statesRemoval":false`)
	if _, err := st.Save(t.Context(), changes(t, `{"policy/ip": {"killStates": true}, "feeds/geoip": `+groups+`,
		"feeds/ipv4": {"groups": [{"name": "A", "statesRemoval": false}, {"name": "B"}]}, "feeds/ipv6": {"groups": [{"name": "A", "statesRemoval": false}]}}`)); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]*Store{"after the save": st, "loaded again": open(t, dir)} {
		kill, removal := killOptions(t, s)
		want := []any{false, true, false, true, true, true, false, true, true, true, true, true} // pfB_Asia is the fourth continent
		if kill != true || jsonOf(t, removal) != jsonOf(t, want) {
			t.Errorf("%s: killStates = %v, statesRemoval = %v; want true and %v", name, kill, removal, want)
		}
	}
	for field, change := range map[string]string{
		"policy/ip.killStates":                `{"policy/ip": {"killStates": "on"}}`,
		"feeds/ipv4.groups[0].statesRemoval":  `{"feeds/ipv4": {"groups": [{"name": "A", "statesRemoval": "disabled"}]}}`,
		"feeds/dnsbl.groups[0].statesRemoval": `{"feeds/dnsbl": {"groups": [{"name": "A", "statesRemoval": true}]}}`,
		"feeds/ipv6.groups[0].statesRemoval":  `{"feeds/ipv6": {"groups": [{"name": "A", "statesRemoval": 1}]}}`,
	} {
		var invalid *ValidationError
		if err := st.Validate(changes(t, change)); !errors.As(err, &invalid) || invalid.Fields[0].Field != field {
			t.Errorf("Validate(%s) = %v, want it refused at %s", change, err, field)
		}
	}
}

// pfSense's adapter refuses a field it does not know, so a save that leaves the options alone names neither; one that sets
// them sends them, and the adapter's refusal is the save's, with nothing changed.
func TestAWriteToTheAdapterLeavesOutTheKillStatesOptionsAtTheirDefaults(t *testing.T) {
	f := newFakeAdapter(t, jsonOf(t, map[string]any{"version": 1, "revision": 7, "settings": adapterSettings()}))
	st := loadFake(t, f, 0)
	if _, err := st.Save(t.Context(), changes(t, `{"policy/ip": {"dedup": false}}`)); err != nil {
		t.Fatal(err)
	}
	w := f.lastWrite()
	for _, want := range []string{`"dedup":false`, `"name":"Abuse"`, `"name":"pfB_Asia"`} {
		if !strings.Contains(w, want) {
			t.Errorf("the write %s lacks %s", w, want)
		}
	}
	for _, unknown := range []string{"killStates", "statesRemoval"} {
		if strings.Contains(w, unknown) {
			t.Errorf("the write names %s, which the adapter refuses: %s", unknown, w)
		}
	}
	if kill, removal := killOptions(t, st); kill != false || removal[0] != true {
		t.Errorf("after the write killStates = %v, statesRemoval = %v; want the defaults still held", kill, removal)
	}
	for change, want := range map[string]string{
		`{"policy/ip": {"killStates": true}}`:                                     `"killStates":true`,
		`{"feeds/ipv6": {"groups": [{"name": "Abuse", "statesRemoval": false}]}}`: `"statesRemoval":false`,
	} {
		f.writeReply(`{"version":1,"error":{"code":"invalid_argument","message":"no","fieldErrors":[{"field":"x","message":"no such field"}]}}`)
		var invalid *ValidationError
		if _, err := st.Save(t.Context(), changes(t, change)); !errors.As(err, &invalid) {
			t.Errorf("Save(%s) = %v, want the adapter's refusal", change, err)
		}
		if w := f.lastWrite(); !strings.Contains(w, want) {
			t.Errorf("Save(%s) sent %s, want it to hold %s", change, w, want)
		}
		if kill, removal := killOptions(t, st); kill != false || removal[1] != true {
			t.Errorf("a refused save changed the options: %v, %v", kill, removal)
		}
	}
}
