package schedule

import (
	"errors"
	"fmt"
	"maps"
	"strconv"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// feedStates are the feeds projection's states as the config.xml rows spell them.
var feedStates = map[string]string{"enabled": "Enabled", "disabled": "Disabled", "hold": "Hold", "flex": "Flex"}

// slotFields are a slot's fields in the order a fault is reported; config.xml names them pfb_schedule_<f> (General) and schedule_<f> (a group).
var slotFields = []string{"weekday", "hour", "minute"}

// ModelFromSettings builds the scheduler's model from Core's settings instead of config.xml: sched is the value of settings/schedule
// and feeds the values of settings/feeds/ipv4, settings/feeds/ipv6 and settings/feeds/dnsbl (keyed by that projection id), as
// decoded JSON or as the settings store holds them (int64 or int integers). It is RuntimeModel over the same inputs the
// adapter reads them from, and the Blacklist job is BlacklistExtra's rule over the projection: enabled when the updates are on
// and a selected provider has categories, and the frequency is EveryDay or Weekly. Weekly is its cadence only for Weekly. A value
// the settings never serve is an error.
//
// Core's feeds are the ones the adapter projects: a group or feed it leaves out (a name or header the download path refuses) is
// not scheduled, where RuntimeModel over config.xml would still carry it or reject the config.
func ModelFromSettings(sched map[string]any, feeds map[string]map[string]any) (Model, error) {
	if _, shared := feeds["feeds/ipv4"]["feeds"]; shared {
		return sharedModel(sched, feeds)
	}
	updates, ok := sched["scheduledUpdates"].(bool)
	if !ok {
		return Model{}, errors.New("schedule: scheduledUpdates is not a bool")
	}
	general := map[string]any{"pfb_scheduled_feed_updates": ""}
	if updates {
		general["pfb_scheduled_feed_updates"] = "on"
	}
	for _, field := range slotFields {
		n, ok := intOf(sched[field])
		if !ok {
			return Model{}, fmt.Errorf("schedule: %s is not a whole number", field)
		}
		general["pfb_schedule_"+field] = strconv.Itoa(n)
	}
	overrides, err := overridesOf(sched["groups"])
	if err != nil {
		return Model{}, err
	}
	sections := map[string]any{}
	for _, family := range families {
		groups, err := groupsOf(feeds["feeds/"+family], family, overrides)
		if err != nil {
			return Model{}, err
		}
		sections[family] = groups
	}
	bl, err := blacklistOf(sched)
	if err != nil {
		return Model{}, err
	}
	return RuntimeModel(general, sections, &Extras{DCC: true, BL: bl})
}

// sharedModel is ModelFromSettings with shared feeds (issue #6119), as the settings schema serves them: each feed has its own schedule, and
// each its entry, by the ID that an Update knows it by. A feed that no enabled group uses has a disabled one, which keeps its times. A
// Custom Source is scheduled for its domain names alone, and the Blacklist job for the categories that groups use.
func sharedModel(sched map[string]any, feeds map[string]map[string]any) (Model, error) {
	updates, ok := sched["scheduledUpdates"].(bool)
	def, known := slotOf(sched)
	freq, _ := sched["categoryFrequency"].(string)
	if !ok || !known {
		return Model{}, errors.New("schedule: scheduledUpdates, weekday, hour or minute is not what the settings serve")
	}
	values := maps.Clone(feeds)
	values["schedule"] = sched
	used, bl := map[string]*feedset.List{}, BL{}
	for _, l := range feedset.Read(values, "").Lists {
		used[l.ID()] = l
		bl.Enabled = bl.Enabled || l.Origin == feedset.Category
	}
	bl = categoryJob(freq, bl.Enabled)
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
	entries = append(entries, Entry{ID: extraPrefix + "dcc", Cadence: "EveryDay", Enabled: true},
		Entry{ID: extraPrefix + "bl", Cadence: bl.Cadence, Enabled: bl.Enabled})
	return Model{ConfigHash: configHash(updates, def, entries), Scheduled: updates, Default: def, Entries: entries}, nil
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

// overridesOf is the schedule's groups that override the default slot, by id, as the config.xml keys RuntimeModel reads.
func overridesOf(v any) (map[string]map[string]any, error) {
	list, ok := v.([]any)
	if !ok {
		return nil, errors.New("schedule: groups is not a list")
	}
	overrides := map[string]map[string]any{}
	for i, raw := range list {
		g, ok := raw.(map[string]any)
		id, idOK := g["id"].(string)
		override, overrideOK := g["override"].(bool)
		if !ok || !idOK || !overrideOK {
			return nil, fmt.Errorf("schedule: groups[%d] is not a group", i)
		}
		if !override {
			continue
		}
		slot := map[string]any{"schedule_override": "on"}
		for _, field := range slotFields {
			n, ok := intOf(g[field])
			if !ok {
				return nil, fmt.Errorf("schedule: groups[%d].%s is not a whole number", i, field)
			}
			slot["schedule_"+field] = strconv.Itoa(n)
		}
		overrides[id] = slot
	}
	return overrides, nil
}

// groupsOf is the groups of one feeds projection as RuntimeModel's section: config.xml's keys for what the model reads.
func groupsOf(projection map[string]any, family string, overrides map[string]map[string]any) ([]any, error) {
	list, ok := projection["groups"].([]any)
	if !ok {
		return nil, fmt.Errorf("feeds/%s: groups is not a list", family)
	}
	groups := make([]any, 0, len(list))
	for i, raw := range list {
		g, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("feeds/%s: groups[%d] is not a group", family, i)
		}
		group := map[string]any{"aliasname": g["name"], "action": g["action"], "cron": g["updateFrequency"], "schedule_override": ""}
		if name, ok := g["name"].(string); ok {
			for k, v := range overrides[family+"/"+name] {
				group[k] = v
			}
		}
		feedList, ok := g["feeds"].([]any)
		if !ok {
			return nil, fmt.Errorf("feeds/%s: groups[%d].feeds is not a list", family, i)
		}
		rows := make([]any, 0, len(feedList))
		for j, rawFeed := range feedList {
			f, ok := rawFeed.(map[string]any)
			stateName, _ := f["state"].(string)
			state, known := feedStates[stateName]
			if !ok || !known {
				return nil, fmt.Errorf("feeds/%s: groups[%d].feeds[%d] is not a feed with a known state", family, i, j)
			}
			rows = append(rows, map[string]any{"header": f["header"], "url": f["url"], "state": state})
		}
		group["row"] = rows
		groups = append(groups, group)
	}
	return groups, nil
}

// blacklistOf is the extra:bl job from the schedule projection's Blacklist fields.
func blacklistOf(sched map[string]any) (BL, error) {
	updates, updatesOK := sched["categoryUpdates"].(bool)
	freq, freqOK := sched["categoryFrequency"].(string)
	providers, providersOK := sched["categoryProviders"].([]any)
	if _, known := cadenceHours[freq]; !updatesOK || !freqOK || !providersOK || !known {
		return BL{}, errors.New("schedule: categoryUpdates, categoryFrequency or categoryProviders is not what the settings serve")
	}
	chosen := false
	for i, raw := range providers {
		p, ok := raw.(map[string]any)
		selected, selectedOK := p["selected"].(bool)
		categories, categoriesOK := p["categories"].(string)
		if !ok || !selectedOK || !categoriesOK {
			return BL{}, fmt.Errorf("schedule: categoryProviders[%d] is not a provider", i)
		}
		chosen = chosen || (selected && !phpEmpty(categories))
	}
	return categoryJob(freq, updates && chosen), nil
}

// categoryJob is the extra:bl job at a frequency of the settings, used when a category is.
func categoryJob(freq string, used bool) BL {
	if freq == "Never" {
		return BL{Cadence: "EveryDay"}
	}
	return BL{Enabled: used, Cadence: freq}
}
