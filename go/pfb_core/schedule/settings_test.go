package schedule

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// The schedule projection's parity fixture (issue #3941), tests/core/fixtures/settings_schedule_parity.json, frozen against
// today's PHP by tests/php/CoreSettingsScheduleParityTest.php. A case holds the config.xml sections, which only the PHP
// test reads, the projection values the adapter reads from them, and the model PHP's pfb_schedule_runtime_config() computed from the
// configuration (null: PHP rejected it), frozen when that function was removed (#4614), each entry under its feed's ID since #6119. Core builds its model from the projections: it must be
// that model.
type settingsFixtureCase struct {
	ID          string                    `json:"id"`
	Description string                    `json:"description"`
	Schedule    map[string]any            `json:"schedule"`
	Feeds       map[string]map[string]any `json:"feeds"`
	Model       *struct {
		Scheduled bool     `json:"scheduled"`
		Default   Schedule `json:"default"`
		Entries   []Entry  `json:"entries"` // an Entry's fields read from id, cadence, enabled and override
	} `json:"model"`
}

func loadSettingsFixture(t *testing.T) []settingsFixtureCase {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "tests", "core", "fixtures", "settings_schedule_parity.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Schema int                   `json:"schema"`
		Cases  []settingsFixtureCase `json:"cases"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("the fixture does not read: %v", err)
	}
	if doc.Schema != 1 || len(doc.Cases) == 0 {
		t.Fatalf("fixture schema %d with %d cases", doc.Schema, len(doc.Cases))
	}
	return doc.Cases
}

func TestModelFromSettingsIsTheFrozenModelOnEveryFixtureCase(t *testing.T) {
	for _, c := range loadSettingsFixture(t) {
		t.Run(c.ID, func(t *testing.T) {
			got, err := ModelFromSettings(c.Schedule, c.Feeds)
			if err != nil {
				t.Fatalf("%s\nModelFromSettings: %v", c.Description, err)
			}
			if c.Model == nil {
				// PHP rejected the whole config; the projections carry what the adapter reads, so Core has a model of them
				slot := Schedule{Weekday: int(c.Schedule["weekday"].(float64)), Hour: int(c.Schedule["hour"].(float64)), Minute: int(c.Schedule["minute"].(float64))}
				if got.Default != slot {
					t.Errorf("%s\ndefault slot %+v, want what the projection reads: %+v", c.Description, got.Default, slot)
				}
				return
			}
			want := Model{Scheduled: c.Model.Scheduled, Default: c.Model.Default, Entries: c.Model.Entries}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s\nModelFromSettings\n %+v\nfrozen PHP model\n %+v", c.Description, got, want)
			}
		})
	}
}

// Scenario: shared feeds have their own schedules (issue #6119)
// GIVEN feeds that groups use, one of them twice, with their own time or the default one, one that only a disabled group uses, one set to
// Never, Custom Sources with and without domain names, a country and a category
// THEN each feed has one entry under its own id, enabled when an Update has to ask for it, and the Blacklist job is on for the category.
func TestTheModelOfSharedFeedsHasTheirOwnSchedules(t *testing.T) {
	id := func(n int) string { return fmt.Sprintf("0f5e2c1a-1111-4111-8111-%012d", n) }
	feed := func(n int, frequency string, more ...any) map[string]any {
		f := map[string]any{"id": id(n), "name": fmt.Sprintf("F%d", n), "updateFrequency": frequency, "state": "enabled", "weekday": 7.0, "hour": 0.0, "minute": 0.0}
		for i := 0; i < len(more); i += 2 {
			f[more[i].(string)] = more[i+1]
		}
		return f
	}
	group := func(action string, entries ...any) map[string]any {
		return map[string]any{"name": "G" + action, "action": action, "entries": entries}
	}
	use := func(kind, ref string) map[string]any {
		return map[string]any{"kind": kind, "ref": ref, "enabled": true}
	}
	off := use("feed", id(6))
	off["enabled"] = false
	settings := func() (map[string]any, map[string]map[string]any) {
		return map[string]any{"scheduledUpdates": true, "weekday": 7.0, "hour": 0.0, "minute": 0.0, "categoryUpdates": true, "categoryFrequency": "Weekly",
				"categoryProviders": []any{map[string]any{"id": "ut1", "title": "UT1", "selected": true}}},
			map[string]map[string]any{
				"feeds/ipv4": {"feeds": []any{feed(1, "02hours"), feed(2, "EveryDay", "ownTime", true, "hour", 13.0, "minute", 45.0), feed(3, "01hour"),
					feed(4, "Never"), feed(5, "Weekly", "typed", true, "text", "one.example"), feed(6, "01hour")},
					"groups": []any{group("Deny_Both", use("feed", id(1)), use("feed", id(2)), use("country", "NL"), off), group("Permit_Both", use("feed", id(1)), use("feed", id(4)), use("feed", id(5))),
						group("Disabled", use("feed", id(3)))}},
				"feeds/ipv6":  {"feeds": []any{}, "groups": []any{}},
				"feeds/dnsbl": {"feeds": []any{feed(7, "Weekly", "typed", true, "text", "typed.example")}, "groups": []any{group("unbound", use("feed", id(7)), use("category", "ut1/games"))}},
			}
	}
	sched, feeds := settings()
	got, err := ModelFromSettings(sched, feeds)
	if err != nil {
		t.Fatal(err)
	}
	want := []Entry{
		{ID: "ipv4:" + id(1), Cadence: "02hours", Enabled: true},
		{ID: "ipv4:" + id(2), Cadence: "EveryDay", Enabled: true, Override: &Schedule{7, 13, 45}},
		{ID: "ipv4:" + id(3), Cadence: "01hour"}, {ID: "ipv4:" + id(4), Cadence: "Never"},
		{ID: "ipv4:" + id(5), Cadence: "Weekly", Enabled: true}, {ID: "ipv4:" + id(6), Cadence: "01hour"},
		{ID: "dnsbl:" + id(7), Cadence: "Weekly"},
		{ID: "extra:dcc", Cadence: "EveryDay", Enabled: true}, {ID: "extra:bl", Cadence: "Weekly", Enabled: true},
	}
	if !got.Scheduled || got.Default != (Schedule{7, 0, 0}) || !reflect.DeepEqual(got.Entries, want) {
		t.Errorf("the model = %+v,\n want entries %+v", got, want)
	}
	if _, err := RecordOutcome(State{}, want[0].ID, Success, 100, nil); err != nil {
		t.Errorf("the outcome of a shared feed is refused: %v", err)
	}
	sched["scheduledUpdates"], sched["categoryUpdates"] = false, false
	if got, err = ModelFromSettings(sched, feeds); err != nil {
		t.Fatal(err)
	}
	for _, e := range got.Entries {
		if e.Enabled != (e.ID == "extra:dcc") {
			t.Errorf("with the updates off, %s is enabled: %t", e.ID, e.Enabled)
		}
	}
	for name, spoil := range map[string]func(){
		"an unknown frequency": func() { feeds["feeds/ipv4"]["feeds"].([]any)[0].(map[string]any)["updateFrequency"] = "05hours" },
		"no hour":              func() { delete(feeds["feeds/ipv4"]["feeds"].([]any)[0].(map[string]any), "hour") },
		"no default time":      func() { delete(sched, "minute") },
		"a text as weekday":    func() { sched["weekday"] = "7" },
		"a fraction as hour":   func() { sched["hour"] = 1.5 },
		"a text as the switch": func() { sched["scheduledUpdates"] = "on" },
	} {
		sched, feeds = settings()
		if spoil(); func() bool { _, err := ModelFromSettings(sched, feeds); return err == nil }() {
			t.Errorf("%s is accepted", name)
		}
	}
}

// The DNSBL Categories have the update frequencies of a feed (issue #6101).
func TestModelFromSettingsTakesEveryFrequencyOfTheCategories(t *testing.T) {
	for cadence := range cadenceHours {
		sched := map[string]any{"scheduledUpdates": true, "weekday": int64(7), "hour": int64(0), "minute": int64(15), "categoryUpdates": true,
			"categoryFrequency": cadence, "categoryProviders": []any{map[string]any{"id": "ut1", "title": "UT1", "selected": true}}}
		use := []any{map[string]any{"kind": "category", "ref": "ut1/adult", "enabled": true}}
		feeds := map[string]map[string]any{"feeds/dnsbl": {"feeds": []any{}, "groups": []any{map[string]any{"name": "G", "action": "unbound", "entries": use}}}}
		m, err := ModelFromSettings(sched, feeds)
		if err != nil {
			t.Errorf("%s: %v", cadence, err)
			continue
		}
		want := Entry{ID: "extra:bl", Cadence: cadence, Enabled: true}
		if cadence == "Never" {
			want = Entry{ID: "extra:bl", Cadence: "EveryDay"}
		}
		if got := m.Entries[len(m.Entries)-1]; got != want || m.Default != (Schedule{7, 0, 15}) {
			t.Errorf("%s: the entry is %+v, want %+v; the default time is %+v", cadence, got, want, m.Default)
		}
	}
}

// An item moves to the ID that its feed has now, and never over the item that is there already.
func TestAnItemMovesToTheIDOfItsFeed(t *testing.T) {
	at := func(n int64) Item { return Item{LastSuccessfulCheck: &n} }
	st := State{"a": at(1), "b": at(2), "c": at(3)}
	got := st.Moved(map[string]string{"a": "new", "b": "c", "gone": "d"})
	if want := (State{"new": at(1), "c": at(3)}); !reflect.DeepEqual(got, want) {
		t.Errorf("moved = %v, want %v", got, want)
	}
	if len(st) != 3 {
		t.Error("the state of before was changed")
	}
}
