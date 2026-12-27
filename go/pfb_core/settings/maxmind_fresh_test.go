package settings

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// #5907: MaxMind requires current data, so no setting keeps old country data. The switch that stopped the country lists' download is
// retired: a store that still holds it loads without it, whatever its value, and the API takes it from no one.
func TestTheRetiredMaxMindCSVSwitchIsIgnoredWhereStored(t *testing.T) {
	for _, stored := range []string{`true`, `false`, `"on"`} {
		dir := writeStore(t, `{"format":1,"revision":3,"projections":{"extras":{"values":{"maxmindAccount":"12","maxmindCsvDisabled":`+stored+`}}}}`)
		st, err := Open(dir, Production())
		if err != nil {
			t.Fatalf("%s: Open of a store holding the retired switch: %v", stored, err)
		}
		extras := projection(t, get(t, st), "extras").Value
		if _, ok := extras["maxmindCsvDisabled"]; ok || extras["maxmindAccount"] != "12" {
			t.Errorf("%s: extras read as %s, want no switch and the account kept", stored, jsonOf(t, extras))
		}
		if _, err := st.Save(t.Context(), changes(t, `{"extras": {"maxmindLocale": "de"}}`)); err != nil {
			t.Fatalf("%s: a save after the load: %v", stored, err)
		}
		if raw, err := os.ReadFile(filepath.Join(dir, storeFile)); err != nil || strings.Contains(string(raw), "maxmindCsvDisabled") {
			t.Errorf("%s: the saved store still holds the switch (%v)", stored, err)
		}
		change := changes(t, `{"extras": {"maxmindCsvDisabled": false}}`)
		_, saved := st.Save(t.Context(), change)
		for call, err := range map[string]error{"Save": saved, "Validate": st.Validate(change)} {
			var refused *ValidationError
			if !errors.As(err, &refused) || len(refused.Fields) != 1 || refused.Fields[0].Code != "unknown_field" {
				t.Errorf("%s: %s of the switch = %v, want unknown_field alone", stored, call, err)
			}
		}
	}
}

// #5907: a feed can be on hold and a country of a group cannot, whose data would grow old: an entry has no state to save or to load.
func TestACountryOfAGroupCannotBeOnHold(t *testing.T) {
	for _, id := range []string{"feeds/ipv4", "feeds/ipv6"} {
		value := func(state string) string {
			return `{"feeds":[` + feedJSON(feedA, "T", `, "state": "hold", "url": "https://lists.example/t"`) +
				`],"groups":[{"name":"G","entries":[{"ref":"` + feedA + `"},{"kind":"country","ref":"NL","name":"NL"` + state + `}]}]}`
		}
		open := func(state string) (*Store, error) {
			return Open(writeStore(t, `{"format":1,"revision":3,"projections":{"`+id+`":{"values":`+value(state)+`}}}`), Production())
		}
		st, err := open("")
		if err != nil {
			t.Fatalf("%s: Open of a store holding a feed on hold beside a country: %v", id, err)
		}
		if got := items(projection(t, get(t, st), id).Value, "feeds")[0]["state"]; got != "hold" {
			t.Errorf("%s: the feed loads as %v, want it on hold as stored", id, got)
		}
		if _, err := open(`,"state":"hold"`); err == nil || !strings.Contains(err.Error(), id+".groups[0].entries[1].state") {
			t.Errorf("%s: Open of a store holding a country on hold = %v, want its state refused", id, err)
		}
		change := changes(t, `{"`+id+`":`+value(`,"state":"hold"`)+`}`)
		_, saved := st.Save(t.Context(), change)
		for call, err := range map[string]error{"Save": saved, "Validate": st.Validate(change)} {
			var refused *ValidationError
			if !errors.As(err, &refused) || len(refused.Fields) != 1 || refused.Fields[0].Code != "unknown_field" ||
				refused.Fields[0].Field != id+".groups[0].entries[1].state" {
				t.Errorf("%s: %s of a country on hold = %v, want unknown_field at its state", id, call, err)
			}
		}
	}
}
