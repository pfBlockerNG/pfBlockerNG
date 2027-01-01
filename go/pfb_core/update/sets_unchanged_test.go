package update

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// pairDocument is a settings document as a platform gives it to --check-settings.
type pairDocument map[string]map[string]any

func pairFeedID(name string) string {
	return fmt.Sprintf("%08x-1111-4111-8111-111111111111", name[0])
}

// contents are the parsed lists of the feeds of pairBase, by name, and of the countries; countries of the IPv4 continents have the same.
var contents = map[string]string{"A": "192.0.2.1\n192.0.2.2\n", "B": "192.0.2.1\n198.51.100.1\n", "L": "192.0.2.1\n", "P": "203.0.113.1\n",
	"Q": "203.0.113.2\n", "S": "2001:db8::1\n", "T": "2001:db8::1\n", "D": "192.0.2.2\n203.0.113.200\n",
	"ZA": "203.0.113.64/27\n", "KE": "203.0.113.96/27\n"}

func pairFeed(name string) map[string]any {
	return map[string]any{"id": pairFeedID(name), "name": name, "url": "https://example.org/" + name, "updateFrequency": "01hour"}
}

func pairGroup(name, action string, feeds ...string) map[string]any {
	class, _, _ := strings.Cut(strings.ToLower(strings.TrimPrefix(action, "Alias_")), "_")
	if action == "Exempt" {
		class = "none"
	}
	entries := []any{}
	for _, f := range feeds {
		entries = append(entries, map[string]any{"ref": pairFeedID(f)})
	}
	return map[string]any{"name": name, "action": action, "listClass": class, "entries": entries}
}

// pairBase has a set of every kind: a continent, IPv4 and IPv6 groups (L's alias is for the administrator's own rules), DNSBLIP and
// combined sets.
func pairBase() pairDocument {
	b := pairFeed("B")
	b["url"], b["credential"] = "https://example.org/{key}", "ofB"
	var geo []any
	for _, c := range continents {
		g := map[string]any{"name": c}
		if c == "pfB_Africa" {
			g["action"], g["listClass"], g["countriesV4"] = "Deny_Both", "deny", codes([]string{"ZA"})
		}
		geo = append(geo, g)
	}
	set := func(id string) any {
		return map[string]any{"id": id, "values": []any{map[string]any{"name": "key", "value": "first"}}}
	}
	return pairDocument{
		"feeds/ipv4": {"feeds": []any{pairFeed("A"), b, pairFeed("L"), pairFeed("P"), pairFeed("Q")},
			"groups": []any{pairGroup("A", "Deny_Both", "A"), pairGroup("B", "Deny_Both", "B"), pairGroup("L", "Alias_Deny", "L"), pairGroup("P", "Permit_Both", "P")}},
		"feeds/ipv6":   {"feeds": []any{pairFeed("S"), pairFeed("T")}, "groups": []any{pairGroup("S", "Deny_Both", "S"), pairGroup("T", "Deny_Both", "T")}},
		"feeds/dnsbl":  {"feeds": []any{pairFeed("D")}, "groups": []any{map[string]any{"name": "Ads", "action": "unbound", "entries": []any{map[string]any{"ref": pairFeedID("D")}}}}},
		"feeds/geoip":  {"groups": geo},
		"policy/ip":    {"aggregates": []any{map[string]any{"class": "deny"}, map[string]any{"class": "permit"}}},
		"policy/dnsbl": {"enabled": true, "dnsblIpAction": "Deny_Both"},
		"dns":          {"pfbDnsEnabled": true},
		"ingest":       {},
		"hooks":        {"rows": []any{}},
		"credentials":  {"sets": []any{set("ofB"), set("ofHook"), set("unused")}},
	}
}

// at is the item of a list field of d's projection id whose key is name.
func (d pairDocument) at(id, field, key, name string) map[string]any {
	for _, r := range rows(d[id][field]) {
		if r[key] == name {
			return r
		}
	}
	panic("no " + name)
}

func (d pairDocument) add(id, field string, items ...any) {
	list, _ := d[id][field].([]any)
	d[id][field] = append(list, items...)
}

// use has the IPv4 group use the feed too; text that is not empty makes it a typed one.
func (d pairDocument) use(group, feed, text string) {
	if text != "" {
		d.add("feeds/ipv4", "feeds", map[string]any{"id": pairFeedID(feed), "name": feed, "typed": true, "text": text})
	}
	g := d.at("feeds/ipv4", "groups", "name", group)
	g["entries"] = append(g["entries"].([]any), map[string]any{"ref": pairFeedID(feed)})
}

func (d pairDocument) hook(enabled bool, sets ...any) {
	d.add("hooks", "rows", map[string]any{"id": "0", "when": "pre", "script": "hook_pre_x.star", "enabled": enabled, "credentialSets": sets})
}

func (d pairDocument) credential(id, value string) {
	d.at("credentials", "sets", "id", id)["values"] = []any{map[string]any{"name": "key", "value": value}}
}

func (d pairDocument) swap(i, j int) {
	g := d["feeds/ipv4"]["groups"].([]any)
	g[i], g[j] = g[j], g[i]
}

// loaded is d as a load gives it.
func (d pairDocument) loaded(t *testing.T) map[string]map[string]any {
	t.Helper()
	var document map[string]map[string]json.RawMessage
	b, err := json.Marshal(d)
	if err != nil || json.Unmarshal(b, &document) != nil {
		t.Fatalf("no document: %v", err)
	}
	errs, faults, values := settings.Check(settings.Production(), document, nil)
	if errs != nil || faults != nil {
		t.Fatalf("the settings do not load: %+v %+v", errs, faults)
	}
	return values
}

// builtRows are the rows of each set that a build of values from the same downloads publishes, by resource.
func builtRows(t *testing.T, values map[string]map[string]any) map[string][]string {
	t.Helper()
	s := ipTree(t)
	in := IPInput{Settings: values, DNSBLIP: []GeoSet{}}
	blocked := ""
	for _, l := range feedset.Read(values, "").Lists {
		text := contents[l.Name]
		if l.Origin == feedset.Typed {
			text = strings.TrimSpace(l.Text) + "\n"
		}
		if l.Kind == "dnsbl" {
			blocked += text
			continue
		}
		touch(t, filepath.Join(s.FeedDirs[l.Kind], l.Stem+".parsed.ip"), text)
	}
	for _, c := range continentSets(values["feeds/geoip"]) {
		text := ""
		for _, iso := range c.isos {
			text += contents[iso]
		}
		c.Path = filepath.Join(s.Folders[c.ListClass], c.Alias+".txt")
		touch(t, c.Path, text)
		in.GeoSets = append(in.GeoSets, c.GeoSet)
	}
	for _, d := range dnsblipSets(values) {
		d.Path = filepath.Join(t.TempDir(), d.Alias)
		text := ""
		if d.Family == "ipv4" {
			text = blocked
		}
		touch(t, d.Path, text)
		in.DNSBLIP = append(in.DNSBLIP, d)
	}
	out := map[string][]string{}
	for _, r := range build(t, s, in).Resources {
		out[r.ID] = body(t, s.Store, r.ID)
	}
	return out
}

// #6821: WHEN a platform asks which sets a change cannot alter THEN none of those it is given has other rows when both documents are built
// from the same downloads, and the sets that the change has nothing to do with are among them.
func TestTheSetsAChangeCannotAlter(t *testing.T) {
	t.Parallel()
	const combined4, combined6 = "ip-aggregate/deny/ipv4", "ip-aggregate/deny/ipv6"
	deny4 := []string{combined4, "ip-set/A/ipv4", "ip-set/Africa/ipv4", "ip-set/B/ipv4", "ip-set/DNSBLIP/ipv4", "ip-set/L/ipv4"}
	var all []string
	for _, s := range Sets(pairBase().loaded(t)) {
		all = append(all, s.Resource)
	}
	if want := slices.Concat(deny4, []string{combined6, "ip-aggregate/permit/ipv4", "ip-aggregate/permit/ipv6", "ip-set/P/ipv4", "ip-set/S/ipv6",
		"ip-set/T/ipv6", "ip-set/DNSBLIP/ipv6"}); !slices.Equal(slices.Sorted(slices.Values(want)), slices.Sorted(slices.Values(all))) {
		t.Fatalf("the base has %q, want %q", all, want)
	}
	policy := func(name string, value any) func(pairDocument) {
		return func(d pairDocument) { d["policy/ip"][name] = value }
	}
	dedup := policy("dedup", true)
	reputation := func(d pairDocument) { d["policy/ip"]["pMax"], d["policy/ip"]["pMaxLimit"] = true, 5 }
	dMax := func(d pairDocument) { d["policy/ip"]["dMax"], d["policy/ip"]["dMaxLimit"] = true, 5 }
	readsFile := func(d pairDocument, action, file string) {
		f := pairFeed("M")
		f["url"] = "file:///var/db/pfblockerng/core/" + file
		d.add("feeds/ipv4", "feeds", f)
		d.add("feeds/ipv4", "groups", pairGroup("M", action, "M"))
	}
	reputationList := func(d pairDocument) {
		dMax(d)
		readsFile(d, "Alias_Match", "match/generated/pfB_Match_Exempt_v4.txt")
	}
	category := func(d pairDocument) {
		d["schedule"] = map[string]any{"categoryUpdates": true, "categoryProviders": []any{map[string]any{"id": "ut1", "title": "UT1", "selected": true,
			"feed": "https://example.org/ut1.tar.gz", "username": "u", "password": "first"}}}
		d.at("feeds/dnsbl", "groups", "name", "Ads")["entries"] = []any{map[string]any{"kind": "category", "ref": "ut1/ads"}}
	}
	blocked := []string{combined4, combined6, "ip-set/DNSBLIP/ipv4", "ip-set/DNSBLIP/ipv6"}
	for _, tc := range []struct {
		name           string
		current        func(pairDocument) // what the settings in force have besides the base; nil for nothing
		change         func(pairDocument)
		altered, moves []string // the sets that are not unchanged, and those of them whose rows do differ
	}{
		{"nothing", nil, func(pairDocument) {}, nil, nil},
		{"settings of other things", nil, func(d pairDocument) {
			d["policy/ip"]["killStates"] = true
			d["dns"]["decisionCacheMax"] = 5000
			d["crowdsec"] = map[string]any{"logLevel": "debug"}
			d["events"] = map[string]any{}
			d.at("feeds/ipv4", "groups", "name", "A")["statesRemoval"] = false
			d.at("feeds/ipv4", "feeds", "name", "A")["updateFrequency"] = "04hours"
			d.at("feeds/ipv4", "feeds", "name", "Q")["url"] = "https://example.org/used/by/no/group"
			d.credential("unused", "second")
			d.hook(false)
		}, nil, nil},
		{"another combined set", nil, func(d pairDocument) { d.add("policy/ip", "aggregates", map[string]any{"class": "match"}) },
			[]string{"ip-aggregate/match/ipv4", "ip-aggregate/match/ipv6"}, nil},
		{"the order of two groups", nil, func(d pairDocument) { d.swap(0, 1) }, []string{combined4}, nil},
		{"the order with De-Duplication", dedup, func(d pairDocument) { d.swap(0, 1) },
			[]string{combined4, "ip-set/A/ipv4", "ip-set/B/ipv4", "ip-set/DNSBLIP/ipv4"}, []string{"ip-set/A/ipv4", "ip-set/B/ipv4"}},
		{"a later group with De-Duplication", dedup, func(d pairDocument) { d.use("B", "N", "203.0.113.200") },
			[]string{combined4, "ip-set/B/ipv4", "ip-set/DNSBLIP/ipv4"}, []string{"ip-set/B/ipv4", "ip-set/DNSBLIP/ipv4"}},
		{"an earlier continent with De-Duplication", dedup, func(d pairDocument) {
			d.at("feeds/geoip", "groups", "name", "pfB_Africa")["countriesV4"] = codes([]string{"ZA", "KE"})
		}, []string{combined4, "ip-set/A/ipv4", "ip-set/Africa/ipv4", "ip-set/B/ipv4", "ip-set/DNSBLIP/ipv4"}, []string{combined4, "ip-set/Africa/ipv4"}},
		{"a direction with De-Duplication", dedup, func(d pairDocument) { d.at("feeds/ipv4", "groups", "name", "A")["action"] = "Deny_Inbound" },
			[]string{combined4, "ip-set/A/ipv4", "ip-set/B/ipv4", "ip-set/DNSBLIP/ipv4"}, []string{"ip-set/B/ipv4", "ip-set/DNSBLIP/ipv4"}},
		{"De-Duplication itself", nil, dedup, all, []string{"ip-set/B/ipv4", "ip-set/T/ipv6"}},
		{"a feed of a group", nil, func(d pairDocument) { d.use("A", "N", "198.51.100.9") }, []string{combined4, "ip-set/A/ipv4"}, []string{combined4, "ip-set/A/ipv4"}},
		{"a feed with Reputation", reputation, func(d pairDocument) { d.use("B", "N", "192.0.2.3\n192.0.2.4") }, deny4, []string{"ip-set/A/ipv4", "ip-set/B/ipv4"}},
		{"an Exempt group", nil, func(d pairDocument) {
			d.add("feeds/ipv4", "groups", pairGroup("Ex", "Exempt"))
			d.use("Ex", "N", "192.0.2.1")
		}, deny4, []string{"ip-set/A/ipv4", "ip-set/B/ipv4", "ip-set/L/ipv4"}},
		{"a member of a combined set", nil, func(d pairDocument) { d.use("P", "Q", "") }, []string{"ip-aggregate/permit/ipv4", "ip-set/P/ipv4"},
			[]string{"ip-aggregate/permit/ipv4", "ip-set/P/ipv4"}},
		{"a member that leaves a combined set", nil, func(d pairDocument) { d.at("feeds/ipv4", "groups", "name", "P")["action"] = "Disabled" },
			[]string{"ip-aggregate/permit/ipv4"}, []string{"ip-aggregate/permit/ipv4"}},
		{"a new group", nil, func(d pairDocument) { d.add("feeds/ipv4", "groups", pairGroup("New", "Permit_Both", "Q")) },
			[]string{"ip-aggregate/permit/ipv4", "ip-set/New/ipv4"}, []string{"ip-aggregate/permit/ipv4"}},
		{"the list of DNSBLIP", nil, func(d pairDocument) {
			rows(d.at("feeds/dnsbl", "groups", "name", "Ads")["entries"])[0]["enabled"] = false
		},
			[]string{combined4, combined6, "ip-set/DNSBLIP/ipv4", "ip-set/DNSBLIP/ipv6"}, []string{combined4, "ip-set/DNSBLIP/ipv4"}},
		{"the address of a feed", nil, func(d pairDocument) { d.at("feeds/ipv4", "feeds", "name", "A")["url"] = "https://example.org/other" },
			[]string{combined4, "ip-set/A/ipv4"}, nil},
		{"a credential of a feed", nil, func(d pairDocument) { d.credential("ofB", "second") }, []string{combined4, "ip-set/B/ipv4"}, nil},
		{"an ingest limit", nil, func(d pairDocument) { d["ingest"]["cidrLimitV4"] = 17 }, all, nil},
		{"a hook", nil, func(d pairDocument) { d.hook(true) }, all, nil},
		{"the source of countries and AS numbers", nil, func(d pairDocument) { d["extras"] = map[string]any{"countryProvider": "ipinfo"} }, all, nil},
		{"the CIDR limit of a group", nil, func(d pairDocument) { d.at("feeds/ipv4", "groups", "name", "A")["cidrLimit"] = 20 }, []string{combined4, "ip-set/A/ipv4"}, nil},
		{"a feed with dMax", dMax, func(d pairDocument) { d.use("B", "N", "192.0.2.3") }, deny4, []string{"ip-set/B/ipv4"}},
		{"a feed with Max", policy("max", true), func(d pairDocument) { d.use("B", "N", "192.0.2.3") }, deny4, []string{"ip-set/B/ipv4"}},
		{"a feed, of whose rows Reputation writes a list that another group reads", reputationList,
			func(d pairDocument) { d.use("B", "N", "192.0.2.3") }, append([]string{"ip-set/M/ipv4"}, deny4...), nil},
		{"something else beside a group that reads a file", reputationList, policy("killStates", true), nil, nil},
		{"a feed of a group whose list the Exempt group reads", func(d pairDocument) { readsFile(d, "Exempt", "permit/P.P_v4.txt") },
			func(d pairDocument) { d.use("P", "Q", "") }, append([]string{"ip-aggregate/permit/ipv4", "ip-set/P/ipv4"}, deny4...), nil},
		{"a DNSBL feed, without DNSBLIP, whose list a group reads", func(d pairDocument) {
			d["policy/dnsbl"]["dnsblIpAction"] = "Disabled"
			readsFile(d, "Alias_Match", "dnsbl/D.txt")
		}, func(d pairDocument) { d.at("feeds/dnsbl", "feeds", "name", "D")["url"] = "https://example.org/other" }, []string{"ip-set/M/ipv4"}, nil},
		{"a group that stands in for a continent without data", func(d pairDocument) { d.add("feeds/ipv4", "groups", pairGroup("Africa", "Permit_Both", "Q")) },
			func(d pairDocument) { d.use("Africa", "N", "203.0.113.3") }, []string{"ip-aggregate/permit/ipv4", "ip-set/Africa/ipv4"}, nil},
		{"the first group", func(d pairDocument) {
			for _, id := range []string{"feeds/ipv4", "feeds/ipv6", "feeds/dnsbl"} {
				d[id]["groups"] = []any{}
			}
		},
			func(d pairDocument) { d.add("feeds/ipv4", "groups", pairGroup("P", "Permit_Both", "P")) },
			[]string{"ip-aggregate/permit/ipv4", "ip-set/P/ipv4"}, []string{"ip-aggregate/permit/ipv4"}},
		{"a continent whose name a group has too", func(d pairDocument) { d.add("feeds/ipv4", "groups", pairGroup("Africa", "Permit_Both", "Q")) },
			func(d pairDocument) {
				d.at("feeds/geoip", "groups", "name", "pfB_Africa")["countriesV4"] = codes([]string{"ZA", "KE"})
			}, []string{combined4, "ip-set/Africa/ipv4"}, []string{"ip-set/Africa/ipv4"}},
		{"the login of a DNSBL category provider", category, func(d pairDocument) {
			rows(d["schedule"]["categoryProviders"])[0]["password"] = "second"
		}, blocked, nil},
		{"the times of the DNSBL categories", category, func(d pairDocument) { d["schedule"]["scheduledUpdates"] = false }, nil, nil},
		{"the limit on regex rules", nil, func(d pairDocument) { d["dns"]["regexCap"] = d["dns"]["regexCap"] != true }, blocked, nil},
		{"the catalog of feeds, which goes back to the one of the package", nil, func(d pairDocument) { d["maintenance"] = map[string]any{"feedCatalogUpdates": "off"} }, all, nil},
		{"a feed on hold that no group uses, whose list a group reads", func(d pairDocument) {
			f := pairFeed("H")
			f["state"] = "hold"
			d.add("feeds/dnsbl", "feeds", f)
			readsFile(d, "Alias_Match", "dnsbl/H.txt")
		}, func(d pairDocument) { d["feeds/dnsbl"]["feeds"] = d["feeds/dnsbl"]["feeds"].([]any)[:1] }, []string{"ip-set/M/ipv4"}, nil},
		{"the folder of a continent, whose list a group reads", func(d pairDocument) {
			g := d.at("feeds/geoip", "groups", "name", "pfB_Africa")
			g["action"], g["listClass"] = "Permit_Outbound", "permit"
			readsFile(d, "Alias_Match", "native/pfB_Africa_v4.txt")
		}, func(d pairDocument) { d.at("feeds/geoip", "groups", "name", "pfB_Africa")["listClass"] = "native" },
			[]string{"ip-aggregate/permit/ipv4", "ip-set/Africa/ipv4", "ip-set/M/ipv4"}, []string{"ip-aggregate/permit/ipv4"}},
		{"the countries of a continent, whose list a group reads", func(d pairDocument) { readsFile(d, "Alias_Match", "deny/pfB_Africa_v4.txt") },
			func(d pairDocument) {
				d.at("feeds/geoip", "groups", "name", "pfB_Africa")["countriesV4"] = codes([]string{"ZA", "KE"})
			}, []string{combined4, "ip-set/Africa/ipv4", "ip-set/M/ipv4"}, []string{"ip-set/Africa/ipv4"}},
		{"an IPv6 Exempt group", nil, func(d pairDocument) {
			d.add("feeds/ipv6", "feeds", map[string]any{"id": pairFeedID("N"), "name": "N", "typed": true, "text": "2001:db8::1"})
			d.add("feeds/ipv6", "groups", pairGroup("Ex", "Exempt", "N"))
		}, []string{combined6, "ip-set/DNSBLIP/ipv6", "ip-set/S/ipv6", "ip-set/T/ipv6"}, []string{"ip-set/S/ipv6", "ip-set/T/ipv6"}},
		{"the description of a hook", func(d pairDocument) { d.hook(true) }, func(d pairDocument) { rows(d["hooks"]["rows"])[0]["description"] = "x" }, nil, nil},
		{"a credential of a hook", func(d pairDocument) { d.hook(true, map[string]any{"id": "ofHook"}) }, func(d pairDocument) { d.credential("ofHook", "second") }, all, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			current, candidate := pairBase(), pairBase()
			if tc.current != nil {
				tc.current(current)
				tc.current(candidate)
			}
			tc.change(candidate)
			before, after := current.loaded(t), candidate.loaded(t)
			was, is := builtRows(t, before), builtRows(t, after)
			var altered []string
			for _, s := range SetsSince(before, after) {
				switch {
				case s.Unchanged == nil:
					t.Fatalf("%s: no answer", s.Resource)
				case !*s.Unchanged:
					altered = append(altered, s.Resource)
				case !slices.Equal(was[s.Resource], is[s.Resource]):
					t.Errorf("%s is called unchanged, but had %q and has %q", s.Resource, was[s.Resource], is[s.Resource])
				}
			}
			if want := slices.Sorted(slices.Values(tc.altered)); !slices.Equal(slices.Sorted(slices.Values(altered)), want) {
				t.Errorf("altered: %q, want %q", altered, want)
			}
			for _, id := range tc.moves { // else the pair does not test what it is for
				if slices.Equal(was[id], is[id]) {
					t.Errorf("%s has the rows %q in both", id, is[id])
				}
			}
		})
	}
}
