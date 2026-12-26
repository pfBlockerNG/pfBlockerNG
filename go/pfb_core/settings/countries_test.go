package settings

import (
	"errors"
	"testing"
)

// saveFaults are the fields a save of raw as feeds/ipv4 refuses, by code; none when it is taken.
func saveFaults(t *testing.T, st *Store, raw string) map[string]string {
	t.Helper()
	_, err := st.Save(t.Context(), changes(t, `{"feeds/ipv4": `+raw+`}`))
	faults := map[string]string{}
	var refused *ValidationError
	if errors.As(err, &refused) {
		for _, f := range refused.Fields {
			faults[f.Field] = f.Code
		}
	} else if err != nil {
		t.Fatal(err)
	}
	return faults
}

func countryGroup(entries string) string {
	return `{"groups": [{"name": "G", "entries": [` + entries + `]}]}`
}

// #6124: a country is an entry of an IP group and no feed. It has a name, a code, scripts, and is on or off; what only a feed has is refused.
func TestACountryIsNoFeed(t *testing.T) {
	const at = "feeds/ipv4.groups[0].entries[0]."
	for name, tc := range map[string]struct {
		entry string
		field string // refused, "" when it is taken
		code  string
	}{
		"a country":            {`{"header": "Germany", "kind": "country", "code": "DE", "preScript": "a.star", "postScript": "b.star"}`, "", ""},
		"a country off":        {`{"header": "Germany", "kind": "country", "code": "DE_rep", "state": "disabled"}`, "", ""},
		"off without a code":   {`{"header": "Germany", "kind": "country", "state": "disabled"}`, "", ""},
		"without a code":       {`{"header": "Germany", "kind": "country"}`, "code", "country_required"},
		"a code no word":       {`{"header": "Germany", "kind": "country", "code": "../DE"}`, "code", "pattern_mismatch"},
		"on hold":              {`{"header": "Germany", "kind": "country", "code": "DE", "state": "hold"}`, "state", "country_state"},
		"on flex":              {`{"header": "Germany", "kind": "country", "code": "DE", "state": "flex"}`, "state", "country_state"},
		"with an address":      {`{"header": "Germany", "kind": "country", "code": "DE", "url": "https://lists.example/de"}`, "url", "not_of_a_country"},
		"with a format":        {`{"header": "Germany", "kind": "country", "code": "DE", "format": "regex"}`, "format", "not_of_a_country"},
		"with a credential":    {`{"header": "Germany", "kind": "country", "code": "DE", "credential": "a"}`, "credential", "not_of_a_country"},
		"with a catalog feed":  {`{"header": "Germany", "kind": "country", "code": "DE", "catalogFeed": "x"}`, "catalogFeed", "not_of_a_country"},
		"a feed with a code":   {`{"header": "F", "url": "https://lists.example/f", "code": "DE"}`, "code", "not_of_a_feed"},
		"the old feed format":  {`{"header": "F", "format": "geoip", "url": "DE"}`, "format", "not_allowed"},
		"a kind there is none": {`{"header": "F", "kind": "planet"}`, "kind", "not_allowed"},
	} {
		st, _ := initialized(t)
		got := saveFaults(t, st, countryGroup(tc.entry))
		if tc.field == "" && len(got) != 0 || tc.field != "" && (len(got) != 1 || got[at+tc.field] != tc.code) {
			t.Errorf("%s: refused %v, want %s %s alone", name, got, tc.field, tc.code)
		}
	}
	st, _ := initialized(t)
	if _, err := st.Save(t.Context(), changes(t, `{"feeds/dnsbl": `+countryGroup(`{"header": "Germany", "kind": "country"}`)+`}`)); err == nil {
		t.Error("a DNSBL group took a country")
	}
}

// #6124: a save takes a new country only when the GeoIP data has it. One the settings have already stays valid when it leaves the data.
func TestANewCountryIsOneOfTheData(t *testing.T) {
	table, failed := []string{"DE", "NL"}, error(nil)
	st, _ := initialized(t)
	st.UseCountries(func() ([]string, error) { return table, failed })
	const code = "feeds/ipv4.groups[0].entries[0].code"
	de, xx := countryGroup(`{"header": "A", "kind": "country", "code": "DE"}`), countryGroup(`{"header": "A", "kind": "country", "code": "XX"}`)
	if got := saveFaults(t, st, xx); len(got) != 1 || got[code] != "unknown_country" {
		t.Errorf("a country the data has not: %v", got)
	}
	if got := saveFaults(t, st, de); len(got) != 0 {
		t.Errorf("a country of the data: %v", got)
	}
	table = []string{"NL"}
	moved := `{"groups": [{"name": "G", "entries": []}, {"name": "H", "entries": [{"header": "B", "kind": "country", "code": "DE"}]}]}`
	if got := saveFaults(t, st, moved); len(got) != 0 {
		t.Errorf("a country of the settings that left the data, in another group: %v", got)
	}
	if got := saveFaults(t, st, `{"groups": [{"name": "G", "entries": [{"header": "A", "kind": "country", "code": "XX"}]}]}`); got[code] != "unknown_country" {
		t.Errorf("changed to one the data has not: %v", got)
	}
	for name, set := range map[string]func(){"no data yet": func() { table = nil }, "data that cannot be read": func() { failed = errors.New("x") }} {
		table, failed = []string{"NL"}, nil
		set()
		nl := `{"groups": [{"name": "H", "entries": [{"header": "B", "kind": "country", "code": "DE"}, {"header": "C", "kind": "country", "code": "NL"}]}]}`
		if got := saveFaults(t, st, nl); len(got) != 1 || got["feeds/ipv4.groups[0].entries[1].code"] != "no_country_data" {
			t.Errorf("%s: %v, want the new country alone refused", name, got)
		}
	}
}
