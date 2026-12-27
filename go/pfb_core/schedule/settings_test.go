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
// today's PHP by tests/php/CoreSettingsScheduleParityTest.php. A case holds the config.xml sections, the projection values
// the adapter reads from them, and the model PHP's pfb_schedule_runtime_config() computed from them (null: PHP rejected the
// config), frozen when that function was removed (#4614, after the tick retired in #4599). Core builds its model from the projections: it must be
// that model, config_hash included.
type settingsFixtureCase struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Config      struct {
		Gen       map[string]any `json:"gen"`
		IPv4      []any          `json:"ipv4"`
		IPv6      []any          `json:"ipv6"`
		DNSBL     []any          `json:"dnsbl"`
		Blacklist map[string]any `json:"blacklist"`
	} `json:"config"`
	Schedule map[string]any            `json:"schedule"`
	Feeds    map[string]map[string]any `json:"feeds"`
	Model    *struct {
		ConfigHash string   `json:"config_hash"`
		Scheduled  bool     `json:"scheduled"`
		Default    Schedule `json:"default"`
		Entries    []Entry  `json:"entries"` // an Entry's fields read from id, cadence, enabled and override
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

// runtimeModelOfConfig is RuntimeModel and BlacklistExtra over the case's config.xml sections, with the registry's defaults
// (on, Sunday 00:00) for the General keys it leaves out, as pfb_schedule_runtime_config() read them.
func (c settingsFixtureCase) runtimeModelOfConfig(t *testing.T) (Model, error) {
	t.Helper()
	general := map[string]any{"pfb_scheduled_feed_updates": "on", "pfb_schedule_weekday": "7", "pfb_schedule_hour": "0", "pfb_schedule_minute": "0"}
	for k, v := range c.Config.Gen {
		general[k] = v
	}
	list := func(groups []any) any {
		if groups == nil {
			return []any{}
		}
		return groups
	}
	sections := map[string]any{"ipv4": list(c.Config.IPv4), "ipv6": list(c.Config.IPv6), "dnsbl": list(c.Config.DNSBL)}
	bl, err := BlacklistExtra(c.Config.Blacklist)
	if err != nil {
		t.Fatalf("%s: %v", c.ID, err)
	}
	return RuntimeModel(general, sections, &Extras{DCC: true, BL: bl})
}

func TestModelFromSettingsIsTheFrozenModelOnEveryFixtureCase(t *testing.T) {
	for _, c := range loadSettingsFixture(t) {
		t.Run(c.ID, func(t *testing.T) {
			viaConfig, configErr := c.runtimeModelOfConfig(t)
			got, err := ModelFromSettings(c.Schedule, c.Feeds)
			if err != nil {
				t.Fatalf("%s\nModelFromSettings: %v", c.Description, err)
			}
			if c.Model == nil {
				// PHP rejected the whole config; the projections carry what the adapter reads, so Core has a model of them
				if configErr == nil {
					t.Fatalf("%s\nRuntimeModel accepts a config PHP rejected", c.Description)
				}
				slot := Schedule{Weekday: int(c.Schedule["weekday"].(float64)), Hour: int(c.Schedule["hour"].(float64)), Minute: int(c.Schedule["minute"].(float64))}
				if got.Default != slot {
					t.Errorf("%s\ndefault slot %+v, want what the projection reads: %+v", c.Description, got.Default, slot)
				}
				return
			}
			if configErr != nil {
				t.Fatalf("%s\nRuntimeModel rejects the config: %v", c.Description, configErr)
			}
			want := Model{ConfigHash: c.Model.ConfigHash, Scheduled: c.Model.Scheduled, Default: c.Model.Default, Entries: c.Model.Entries}
			if !reflect.DeepEqual(viaConfig, want) {
				t.Errorf("%s\nRuntimeModel of the config\n %+v\nfrozen PHP model\n %+v", c.Description, viaConfig, want)
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s\nModelFromSettings\n %+v\nfrozen PHP model\n %+v", c.Description, got, want)
			}
		})
	}
}

// What Core's store serves has Go integers where a decoded document has float64: both build the same model.
func TestModelFromSettingsTakesIntegersAsTheStoreHoldsThem(t *testing.T) {
	sched := map[string]any{"scheduledUpdates": true, "weekday": int64(3), "hour": int64(2), "minute": int64(15), "groups": []any{
		map[string]any{"id": "ipv4/A", "override": true, "weekday": int64(5), "hour": int64(13), "minute": int64(45)}},
		"categoryUpdates": false, "categoryFrequency": "Never", "categoryProviders": []any{}}
	feeds := map[string]map[string]any{
		"feeds/ipv4": {"groups": []any{map[string]any{"name": "A", "action": "Deny_Inbound", "updateFrequency": "EveryDay", "feeds": []any{
			map[string]any{"header": "F", "state": "enabled", "url": "https://example.org/f"}}}}},
		"feeds/ipv6":  {"groups": []any{}},
		"feeds/dnsbl": {"groups": []any{}},
	}
	got, err := ModelFromSettings(sched, feeds)
	if err != nil {
		t.Fatal(err)
	}
	want := Entry{ID: "ipv4:F_v4", Cadence: "EveryDay", Enabled: true, Override: &Schedule{Weekday: 5, Hour: 13, Minute: 45}}
	if got.Default != (Schedule{Weekday: 3, Hour: 2, Minute: 15}) || len(got.Entries) != 3 || !reflect.DeepEqual(got.Entries[0], want) {
		t.Errorf("ModelFromSettings = %+v, want the default 3/2/15 and %+v first", got, want)
	}
}

// A value the settings store never serves is an error, not a model and not a panic.
func TestModelFromSettingsRefusesWhatTheStoreNeverServes(t *testing.T) {
	good := func() (map[string]any, map[string]map[string]any) {
		return map[string]any{"scheduledUpdates": true, "weekday": 7.0, "hour": 0.0, "minute": 0.0, "groups": []any{},
				"categoryUpdates": false, "categoryFrequency": "Never", "categoryProviders": []any{}},
			map[string]map[string]any{"feeds/ipv4": {"groups": []any{}}, "feeds/ipv6": {"groups": []any{}}, "feeds/dnsbl": {"groups": []any{}}}
	}
	sched, feeds := good()
	if _, err := ModelFromSettings(sched, feeds); err != nil {
		t.Fatalf("the control is refused: %v", err)
	}
	for name, spoil := range map[string]func(sched map[string]any, feeds map[string]map[string]any){
		"scheduledUpdates a string":  func(s map[string]any, _ map[string]map[string]any) { s["scheduledUpdates"] = "on" },
		"weekday a string":           func(s map[string]any, _ map[string]map[string]any) { s["weekday"] = "7" },
		"weekday 8":                  func(s map[string]any, _ map[string]map[string]any) { s["weekday"] = 8.0 },
		"minute 20":                  func(s map[string]any, _ map[string]map[string]any) { s["minute"] = 20.0 },
		"hour a fraction":            func(s map[string]any, _ map[string]map[string]any) { s["hour"] = 1.5 },
		"groups not a list":          func(s map[string]any, _ map[string]map[string]any) { s["groups"] = "x" },
		"a group not an object":      func(s map[string]any, _ map[string]map[string]any) { s["groups"] = []any{"x"} },
		"categoryFrequency unknown":  func(s map[string]any, _ map[string]map[string]any) { s["categoryFrequency"] = "Daily" },
		"a provider not an object":   func(s map[string]any, _ map[string]map[string]any) { s["categoryProviders"] = []any{1.0} },
		"a feeds projection missing": func(_ map[string]any, f map[string]map[string]any) { delete(f, "feeds/dnsbl") },
		"a feeds groups missing":     func(_ map[string]any, f map[string]map[string]any) { f["feeds/ipv4"] = map[string]any{} },
		"a feed state unknown": func(_ map[string]any, f map[string]map[string]any) {
			f["feeds/ipv4"] = map[string]any{"groups": []any{map[string]any{"name": "A", "action": "Disabled", "updateFrequency": "Never",
				"feeds": []any{map[string]any{"header": "F", "state": "on", "url": "u"}}}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			sched, feeds := good()
			spoil(sched, feeds)
			if m, err := ModelFromSettings(sched, feeds); err == nil {
				t.Errorf("ModelFromSettings accepted it: %+v", m)
			}
		})
	}
	if _, err := ModelFromSettings(nil, nil); err == nil {
		t.Error("ModelFromSettings(nil, nil) accepted it")
	}
}

// Which fault ModelFromSettings reports does not depend on map order: with several bad slot fields it names the first of
// weekday, hour and minute, so a log line and a test see the same one every time.
func TestModelFromSettingsNamesTheFirstBadSlotFieldEveryTime(t *testing.T) {
	feeds := map[string]map[string]any{"feeds/ipv4": {"groups": []any{}}, "feeds/ipv6": {"groups": []any{}}, "feeds/dnsbl": {"groups": []any{}}}
	for i := 0; i < 50; i++ {
		general := map[string]any{"scheduledUpdates": true, "weekday": "x", "hour": "y", "minute": "z", "groups": []any{},
			"categoryUpdates": false, "categoryFrequency": "Never", "categoryProviders": []any{}}
		if _, err := ModelFromSettings(general, feeds); err == nil || err.Error() != "schedule: weekday is not a whole number" {
			t.Fatalf("run %d: the default slot's fault = %v, want the weekday's", i, err)
		}
		group := map[string]any{"id": "ipv4/A", "override": true, "weekday": "x", "hour": "y", "minute": "z"}
		sched := map[string]any{"scheduledUpdates": true, "weekday": 7.0, "hour": 0.0, "minute": 0.0, "groups": []any{group},
			"categoryUpdates": false, "categoryFrequency": "Never", "categoryProviders": []any{}}
		if _, err := ModelFromSettings(sched, feeds); err == nil || err.Error() != "schedule: groups[0].weekday is not a whole number" {
			t.Fatalf("run %d: the group slot's fault = %v, want the weekday's", i, err)
		}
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
	} {
		sched, feeds = settings()
		if spoil(); func() bool { _, err := ModelFromSettings(sched, feeds); return err == nil }() {
			t.Errorf("%s is accepted", name)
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
