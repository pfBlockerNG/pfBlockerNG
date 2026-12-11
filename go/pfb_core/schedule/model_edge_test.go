package schedule

import (
	"reflect"
	"testing"
)

// The hostile config shapes PHP's own runtime-model tests pinned (ScheduleRuntimeModelTest, ScheduleRuntimeDiagnosticsTest,
// ExtrasScheduleRuntimeTest) that testdata/schedule.json does not. They went with pfb_schedule_runtime_model() and
// pfb_schedule_runtime_config() (#4614); RuntimeModel and BlacklistExtra keep their verdicts.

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
	for name, sections := range map[string]map[string]any{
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
	for name, s := range map[string]map[string]any{
		"an xml not a string":    section("one", item([]any{}, "One")),
		"an xml off the charset": section("bad;id", item("bad;id", "Bad")),
		"an xml of zero":         section("0", item("0", "Zero")),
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
