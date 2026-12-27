package schedule

import (
	"reflect"
	"strings"
	"testing"
)

// The config shapes PHP's own runtime-model tests pinned (ScheduleRuntimeModelTest, ScheduleRuntimeDiagnosticsTest,
// ExtrasScheduleRuntimeTest), which went with pfb_schedule_runtime_model() and pfb_schedule_runtime_config() (#4614). Some
// also have a case in testdata/schedule.json, which checks the exact reason; the others are pinned only here.

func edgeGeneral() map[string]any {
	return map[string]any{"pfb_scheduled_feed_updates": "on", "pfb_schedule_weekday": "7", "pfb_schedule_hour": "2", "pfb_schedule_minute": "15"}
}

func edgeRow(header string) map[string]any {
	return map[string]any{"header": header, "url": "https://example.test/feed", "state": "Enabled"}
}

func edgeGroup(action any, row any) map[string]any {
	return map[string]any{"aliasname": "Edge", "action": action, "cron": "EveryDay", "schedule_override": "", "row": row}
}

func edgeIPv4(groups ...any) map[string]any {
	return map[string]any{"ipv4": groups, "ipv6": []any{}, "dnsbl": []any{}}
}

func TestRuntimeModelRejectsHostileShapes(t *testing.T) {
	with := func(key string, value any) map[string]any {
		r := edgeRow("hostile")
		r[key] = value
		return r
	}
	override := edgeGroup("Deny_Inbound", []any{edgeRow("a")})
	override["schedule_override"] = "maybe"
	srcint := edgeGroup("Deny_Inbound", []any{edgeRow("a")})
	srcint["srcint"] = []any{"wan"}
	overrideList := edgeGroup("Deny_Inbound", []any{edgeRow("a")})
	overrideList["schedule_override"] = []any{"on"}
	for name, sections := range map[string]map[string]any{
		"an extra section":         {"ipv4": []any{}, "ipv6": []any{}, "dnsbl": []any{}, "geoip": []any{}},
		"a row element not a map":  edgeIPv4(edgeGroup("Deny_Inbound", []any{"x"})),
		"an override not a string": edgeIPv4(overrideList),
		"a section not a list":     {"ipv4": "not-array", "ipv6": []any{}, "dnsbl": []any{}},
		"row a string":             edgeIPv4(edgeGroup("Deny_Inbound", "not-a-list")),
		"row null":                 edgeIPv4(edgeGroup("Deny_Inbound", nil)),
		"row an empty text":        edgeIPv4(edgeGroup("Deny_Inbound", "")),
		"row an integer":           edgeIPv4(edgeGroup("Deny_Inbound", 7.0)),
		"a header off the charset": edgeIPv4(edgeGroup("Deny_Inbound", []any{edgeRow("bad header!")})),
		"a duplicate feed id":      edgeIPv4(edgeGroup("Deny_Inbound", []any{edgeRow("dup")}), edgeGroup("Deny_Inbound", []any{edgeRow("dup")})),
		"an override token":        edgeIPv4(override),
		"a format not a string":    edgeIPv4(edgeGroup("Deny_Inbound", []any{with("format", []any{})})),
		"a url not a string":       edgeIPv4(edgeGroup("Deny_Inbound", []any{with("url", []any{"not-a-url"})})),
		"a state not a string":     edgeIPv4(edgeGroup("Deny_Inbound", []any{with("state", []any{"Enabled"})})),
		"a state unknown":          edgeIPv4(edgeGroup("Deny_Inbound", []any{with("state", "Unknown")})),
		"a header a number":        edgeIPv4(edgeGroup("Deny_Inbound", []any{with("header", 123.0)})),
		"an action not a string":   edgeIPv4(edgeGroup([]any{}, []any{edgeRow("a")})),
		"a srcint not a string":    edgeIPv4(srcint),
	} {
		t.Run(name, func(t *testing.T) {
			if m, err := RuntimeModel(edgeGeneral(), sections, nil); err == nil {
				t.Errorf("RuntimeModel accepted it: %+v", m)
			}
		})
	}
}

func TestRuntimeModelKeepsWhatIsOnlyIncompleteOrInactive(t *testing.T) {
	noURL := edgeRow("nourl")
	delete(noURL, "url")
	emptyURL := edgeRow("emptyurl")
	emptyURL["url"] = ""
	held, disabled := edgeRow("held"), edgeRow("disabled")
	held["state"], disabled["state"] = "Hold", "Disabled"
	rowless := map[string]any{"aliasname": "No_Rows", "action": "Deny_Inbound", "cron": "EveryDay"}
	m, err := RuntimeModel(edgeGeneral(), edgeIPv4(
		rowless,
		edgeGroup("Deny_Inbound", []any{noURL, emptyURL, held, disabled}),
		edgeGroup("unknown-action", []any{edgeRow("inactive")}),
	), nil)
	if err != nil {
		t.Fatalf("RuntimeModel rejected it: %v", err)
	}
	var ids []string
	enabled := map[string]bool{}
	for _, e := range m.Entries {
		ids = append(ids, e.ID)
		enabled[e.ID] = e.Enabled
	}
	if want := []string{"ipv4:held_v4", "ipv4:inactive_v4"}; !reflect.DeepEqual(ids, want) {
		t.Errorf("entries %v, want %v: a group with no rows, a row with no url and a Disabled row give none", ids, want)
	}
	if !enabled["ipv4:held_v4"] || enabled["ipv4:inactive_v4"] {
		t.Errorf("enabled %v: a held row schedules, a group with an unknown action does not", enabled)
	}
}

// A rejection names the alias, its family and the failing check (the deleted PHP diagnostics test, #2855).
func TestRuntimeModelRejectionNamesTheAliasAndTheCheck(t *testing.T) {
	broken := edgeGroup("Deny_Inbound", []any{edgeRow("broken")})
	broken["aliasname"], broken["cron"] = "Broken_List", "Fortnightly"
	_, err := RuntimeModel(edgeGeneral(), edgeIPv4(broken), nil)
	if err == nil {
		t.Fatal("RuntimeModel accepted an unknown cadence")
	}
	for _, want := range []string{"Broken_List", "ipv4", "cron"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the reason %q does not name %q", err, want)
		}
	}
}

// Permit_Both is a scheduling IP action, and the hash sees only cadence, enabled and override: a switch between two
// enabled actions, or a feed credential, leaves it alone.
func TestRuntimeModelEnablesPermitBothAndHashesOnlyWhatSchedules(t *testing.T) {
	ipv6 := func(action string, row map[string]any) map[string]any {
		return map[string]any{"ipv4": []any{}, "ipv6": []any{edgeGroup(action, []any{row})}, "dnsbl": []any{}}
	}
	deny, err := RuntimeModel(edgeGeneral(), ipv6("Deny_Inbound", edgeRow("f")), nil)
	if err != nil {
		t.Fatal(err)
	}
	permit, err := RuntimeModel(edgeGeneral(), ipv6("Permit_Both", edgeRow("f")), nil)
	if err != nil || len(permit.Entries) != 1 || !permit.Entries[0].Enabled {
		t.Fatalf("Permit_Both = %+v, %v: want ipv6:f_v6 enabled", permit, err)
	}
	if permit.ConfigHash != deny.ConfigHash {
		t.Errorf("switching Deny_Inbound to Permit_Both moved the hash: %s != %s", permit.ConfigHash, deny.ConfigHash)
	}
	secret := edgeRow("f")
	secret["username"], secret["password"] = "user", "rotated"
	rotated, err := RuntimeModel(edgeGeneral(), ipv6("Deny_Inbound", secret), nil)
	if err != nil || rotated.ConfigHash != deny.ConfigHash {
		t.Errorf("a feed credential moved the hash: %+v, %v", rotated, err)
	}
}

// What Core runs on: the projection's providers. The second one, selected with categories, enables the job.
func TestModelFromSettingsEnablesCategoryUpdatesFromALaterProvider(t *testing.T) {
	provider := func(selected bool, categories string) map[string]any {
		return map[string]any{"id": "p", "selected": selected, "categories": categories}
	}
	sched := map[string]any{"scheduledUpdates": true, "weekday": 7.0, "hour": 0.0, "minute": 0.0, "groups": []any{},
		"categoryUpdates": true, "categoryFrequency": "EveryDay", "categoryProviders": []any{provider(false, ""), provider(true, "adult")}}
	feeds := map[string]map[string]any{"feeds/ipv4": {"groups": []any{}}, "feeds/ipv6": {"groups": []any{}}, "feeds/dnsbl": {"groups": []any{}}}
	m, err := ModelFromSettings(sched, feeds)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range m.Entries {
		if e.ID == "extra:bl" && e.Enabled {
			return
		}
	}
	t.Errorf("extra:bl is not enabled: %+v", m.Entries)
}

// The DNSBL Category has the update frequencies of a group (issue #6101), with shared feeds (issue #6119) too.
func TestModelFromSettingsTakesEveryFrequencyOfTheCategories(t *testing.T) {
	for cadence := range cadenceHours {
		sched := map[string]any{"scheduledUpdates": true, "weekday": 7.0, "hour": 0.0, "minute": 0.0, "groups": []any{}, "categoryUpdates": true,
			"categoryFrequency": cadence, "categoryProviders": []any{map[string]any{"id": "ut1", "title": "UT1", "selected": true, "categories": "adult"}}}
		use := []any{map[string]any{"kind": "category", "ref": "ut1/adult", "enabled": true}}
		for name, dnsbl := range map[string]map[string]any{
			"groups":       {"groups": []any{}},
			"shared feeds": {"feeds": []any{}, "groups": []any{map[string]any{"name": "G", "action": "unbound", "entries": use}}},
		} {
			feeds := map[string]map[string]any{"feeds/ipv4": {"groups": []any{}}, "feeds/ipv6": {"groups": []any{}}, "feeds/dnsbl": dnsbl}
			if name == "shared feeds" {
				feeds["feeds/ipv4"]["feeds"], feeds["feeds/ipv6"]["feeds"] = []any{}, []any{}
			}
			m, err := ModelFromSettings(sched, feeds)
			if err != nil {
				t.Errorf("%s, %s: %v", name, cadence, err)
				continue
			}
			want := Entry{ID: "extra:bl", Cadence: cadence, Enabled: true}
			if cadence == "Never" {
				want = Entry{ID: "extra:bl", Cadence: "EveryDay"}
			}
			if got := m.Entries[len(m.Entries)-1]; got != want {
				t.Errorf("%s, %s: the entry is %+v, want %+v", name, cadence, got, want)
			}
		}
	}
}

func TestBlacklistExtraHonorsEveryCommaJoinedSelection(t *testing.T) {
	section := func(selected string, items ...any) map[string]any {
		return map[string]any{"blacklist_enable": "Enable", "blacklist_freq": "EveryDay", "blacklist_selected": selected, "item": items}
	}
	item := func(xml any, title string) map[string]any {
		return map[string]any{"xml": xml, "selected": "yes", "title": title, "feed": "https://example.test/" + title}
	}
	bl, err := BlacklistExtra(section("shallalist,ut1", item("shallalist", "Shallalist"), item("ut1", "UT1")))
	if err != nil || !bl.Enabled {
		t.Errorf("BlacklistExtra = %+v, %v: the second selected token (ut1) enables the job", bl, err)
	}
	// Each has a valid selection except "a selection not a string", so the item's own checks are what refuse the others.
	notString := section("ut1", item("ut1", "UT1"))
	notString["blacklist_selected"] = []any{"ut1"}
	feedList := item("ut1", "UT1")
	feedList["feed"] = []any{"https://example.test/ut1"}
	for name, s := range map[string]map[string]any{
		"an xml not a string":      section("ut1", item([]any{}, "One")),
		"an xml off the charset":   section("ut1", item("bad;id", "Bad")),
		"an xml of zero":           section("ut1", item("0", "Zero")),
		"a feed not a string":      section("ut1", feedList),
		"a selection not a string": notString,
	} {
		t.Run(name, func(t *testing.T) {
			if bl, err := BlacklistExtra(s); err == nil {
				t.Errorf("BlacklistExtra accepted it: %+v", bl)
			}
		})
	}
}

// A slot is read only while its override is on: a dormant one, however malformed, neither rejects the model nor moves its hash.
func TestRuntimeModelIgnoresADormantSlot(t *testing.T) {
	plain := edgeGroup("Deny_Inbound", []any{edgeRow("a")})
	dormant := edgeGroup("Deny_Inbound", []any{edgeRow("a")})
	dormant["schedule_weekday"], dormant["schedule_hour"], dormant["schedule_minute"] = []any{"1"}, "not-used", "20"
	want, err := RuntimeModel(edgeGeneral(), edgeIPv4(plain), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := RuntimeModel(edgeGeneral(), edgeIPv4(dormant), nil)
	if err != nil {
		t.Fatalf("RuntimeModel rejected a dormant slot: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("a dormant slot changed the model\n %+v\nwant\n %+v", got, want)
	}
}
