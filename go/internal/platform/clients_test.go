package platform

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// Scenario (#1621): the document carries the platform's aliases and Schedules, an empty one of each too; a section that is not
// loaded keeps no data, and a state this package does not know is refused.
func TestTheDocumentCarriesAliasesAndSchedules(t *testing.T) {
	d := Document{Version: Version,
		Aliases: Aliases{Section{State: Loaded}, map[string][]netip.Prefix{"Kids": {netip.MustParsePrefix("192.0.2.0/28")}, "Empty": nil}},
		Schedules: Schedules{Section{State: Loaded}, map[string][]ScheduleRange{"Work": {{Month: "1", Day: "2", Position: "3", Hour: "8:00-17:00"}},
			"None": nil}}}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Decode(raw); err != nil || !reflect.DeepEqual(got.Aliases, d.Aliases) || !reflect.DeepEqual(got.Schedules, d.Schedules) {
		t.Errorf("the aliases and Schedules back = %+v %+v, %v; want %+v %+v", got.Aliases, got.Schedules, err, d.Aliases, d.Schedules)
	}
	got, err := Decode([]byte(`{"version":1,"aliases":{"state":"failed","reason":"x","aliases":{"Kids":["192.0.2.0/28"]}},
		"schedules":{"state":"absent","schedules":{"Work":[]}}}`))
	if err != nil || got.Aliases.Aliases != nil || got.Aliases.Reason != "x" || got.Schedules.Schedules != nil {
		t.Errorf("sections that are not loaded = %+v %+v, %v; want no data", got.Aliases, got.Schedules, err)
	}
	for _, name := range []string{"aliases", "schedules"} {
		if _, err := Decode([]byte(`{"version":1,"` + name + `":{"state":"stale"}}`)); err == nil || !strings.Contains(err.Error(), name+` section has the unknown state "stale"`) {
			t.Errorf("an unknown state of %s = %v, want it refused", name, err)
		}
	}
}

// Scenario (#5179): a platform with no alias and no Schedule yet says so with an empty list, which is not the same as giving none: the
// first means that nothing exists, the second that nobody can say.
func TestALoadedSectionWithoutEntriesStaysLoadedAndEmpty(t *testing.T) {
	for _, empty := range []bool{true, false} {
		d := Document{Version: Version, Aliases: Aliases{Section: Section{State: Loaded}}, Schedules: Schedules{Section: Section{State: Loaded}}}
		if empty {
			d.Aliases.Aliases, d.Schedules.Schedules = map[string][]netip.Prefix{}, map[string][]ScheduleRange{}
		}
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decode(raw)
		if err != nil || (got.Aliases.Aliases != nil) != empty || (got.Schedules.Schedules != nil) != empty {
			t.Errorf("empty %t: %s reads as %#v %#v, %v; want each map there only when it was given", empty, raw, got.Aliases, got.Schedules, err)
		}
	}
}
