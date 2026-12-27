package schedule

import (
	"errors"
	"fmt"
	"maps"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// Model is what the scheduler plans: the default schedule, and every feed and Extras job in the order of the settings.
type Model struct {
	Scheduled bool
	Default   Schedule
	Entries   []Entry
	Moved     map[string]string // the ID that an item of the state had before, to the one of its entry now (issue #6119)
}

var families = []string{"ipv4", "ipv6", "dnsbl"}

// ModelFromSettings builds the scheduler's model from Core's settings: sched is the value of settings/schedule and feeds the values of
// settings/feeds/ipv4, settings/feeds/ipv6 and settings/feeds/dnsbl (keyed by that projection id), as decoded JSON or as the settings store
// holds them (int64 or int integers). Each feed has its own schedule, and each its entry, by the ID that an Update knows it by. A feed that no
// enabled group uses has a disabled one, which keeps its times. A Custom Source is scheduled for its domain names alone, and the Blacklist job
// for the categories that groups use.
func ModelFromSettings(sched map[string]any, feeds map[string]map[string]any) (Model, error) {
	updates, ok := sched["scheduledUpdates"].(bool)
	def, known := slotOf(sched)
	freq, _ := sched["categoryFrequency"].(string)
	if !ok || !known {
		return Model{}, errors.New("schedule: scheduledUpdates, weekday, hour or minute is not what the settings serve")
	}
	values := maps.Clone(feeds)
	values["schedule"] = sched
	used, categories := map[string]*feedset.List{}, false
	for _, l := range feedset.Read(values, "").Lists {
		used[l.ID()] = l
		categories = categories || l.Origin == feedset.Category
	}
	var entries []Entry
	for _, family := range families {
		list, _ := feeds["feeds/"+family]["feeds"].([]any)
		for i, raw := range list {
			f, _ := raw.(map[string]any)
			ref, _ := f["id"].(string)
			cadence, _ := f["updateFrequency"].(string)
			slot, ok := slotOf(f)
			if _, known := cadenceHours[cadence]; !known || !ok || ref == "" {
				return Model{}, fmt.Errorf("feeds/%s: feeds[%d] has no id or no schedule that is known", family, i)
			}
			e := Entry{ID: family + ":" + ref, Cadence: cadence}
			l := used[e.ID]
			e.Enabled = updates && cadence != "Never" && l != nil && (l.Origin == feedset.Download || l.Names)
			if f["ownTime"] == true {
				e.Override = &slot
			}
			entries = append(entries, e)
		}
	}
	bl := Entry{ID: extraPrefix + "bl", Cadence: freq, Enabled: categories}
	if freq == "Never" {
		bl = Entry{ID: bl.ID, Cadence: "EveryDay"}
	}
	entries = append(entries, Entry{ID: extraPrefix + "dcc", Cadence: "EveryDay", Enabled: true}, bl)
	return Model{Scheduled: updates, Default: def, Entries: entries}, nil
}

// slotOf is the slot of v, whose fields the settings schema holds to their ranges.
func slotOf(v map[string]any) (Schedule, bool) {
	weekday, okW := intOf(v["weekday"])
	hour, okH := intOf(v["hour"])
	minute, okM := intOf(v["minute"])
	return Schedule{weekday, hour, minute}, okW && okH && okM
}

func intOf(v any) (int, bool) {
	switch n := v.(type) {
	case int64:
		return int(n), true
	case int:
		return n, true
	case float64:
		return int(n), n == float64(int(n))
	}
	return 0, false
}
