package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/eventlog"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// says is the changes of a reply in short.
func (s simulatedReply) says() string {
	var out []string
	for _, c := range s.Changes {
		var words []string
		for _, w := range []string{c.Layer, string(c.Code), string(c.Action), c.Feature, c.Entry} {
			if w != "" {
				words = append(words, w)
			}
		}
		if c.List != "" {
			words = append(words, "list="+changeLists[c.List])
		}
		if c.Group != "" {
			words = append(words, "group="+c.Group)
		}
		if c.Policy != "" {
			words = append(words, "policy="+c.Policy)
		}
		out = append(out, strings.Join(append(words, "for="+strings.Join(c.Policies, ",")), " "))
	}
	return strings.Join(out, "; ")
}

// changeLists are the names of the Custom Lists by their IDs.
var changeLists = map[string]string{}

func customList(name, text string, more ...any) map[string]any {
	changeLists[feedID(name)] = name
	changeLists[feedID("Free")], changeLists[feedID("Abuse_custom")] = "Free", "Abuse_custom"
	f := map[string]any{"id": feedID(name), "name": name, "typed": true, "text": text}
	for i := 0; i < len(more); i += 2 {
		f[more[i].(string)] = more[i+1]
	}
	return f
}

func dnsblGroup(name string, uses ...string) map[string]any {
	var entries []any
	for _, u := range uses {
		list, action, _ := strings.Cut(u, " ")
		entries = append(entries, map[string]any{"ref": feedID(list), "action": action})
	}
	return map[string]any{"name": name, "action": "unbound", "entries": entries}
}

// changeSettings has a group for the policy p.kids alone and one for Baseline, each with a Custom List to permit and one to deny.
func changeSettings() map[string]map[string]any {
	v := listedSettings()
	v["feeds/dnsbl"] = map[string]any{
		"feeds":  []any{customList("KidsYes", ""), customList("KidsNo", ""), customList("AllYes", ""), customList("AllNo", ""), customList("Tlds", "", "content", "tlds")},
		"groups": []any{dnsblGroup("Kids", "Tlds permit", "KidsNo deny", "KidsYes permit"), dnsblGroup("All", "AllNo deny", "AllYes permit")}}
	v["policy/clients"] = map[string]any{"userGroups": []any{map[string]any{"id": "g.kids", "name": "Kids", "networks": []any{map[string]any{"network": "192.0.2.0/24"}}}}, "policyOnlyGroups": []any{map[string]any{"group": "Kids"}},
		"policies": []any{map[string]any{"id": "p.kids", "name": "Kids", "enabled": true, "userGroups": []any{map[string]any{"group": "g.kids"}}, "dnsblGroups": []any{map[string]any{"group": "Kids"}}}}}
	return v
}

// changerOf reads the settings as Core does, defaults included.
func changerOf(t *testing.T, values map[string]map[string]any) changer {
	t.Helper()
	st, err := settings.Load(&csBackend{values: values}, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	conf := map[string]map[string]any{}
	for _, id := range []string{"feeds/ipv4", "feeds/ipv6", "feeds/dnsbl", "policy/clients", "schedule"} {
		if conf[id], err = st.GetClear(id); err != nil {
			t.Fatal(err)
		}
	}
	return newChanger(conf)
}

func (r *listedRig) configure(values map[string]map[string]any) {
	r.t.Helper()
	st, err := settings.Load(&csBackend{values: values}, settings.Production())
	if err != nil {
		r.t.Fatal(err)
	}
	r.lister.settings = st
}

// Scenario (#6739): the changes are those that work, and the narrowest comes first. Each of DNS is made, and the same traffic then ends the other way.
func TestSimulateTrafficNamesWhatTurnsADomainAround(t *testing.T) {
	r := newSimulatorRig(t)
	r.lists.configure(changeSettings())
	plain := func(target string) string { return fmt.Sprintf(`{"target": %q}`, target) }
	const both = "dns add_entry permit %[1]s list=KidsYes group=Kids for=p.kids; dns add_entry permit %[1]s list=AllYes group=All for="
	const bothNo = "dns add_entry deny %[1]s list=KidsNo group=Kids for=p.kids; dns add_entry deny %[1]s list=AllNo group=All for="
	for _, c := range []struct {
		name, params, want string
		baseYes, kidsYes   []string // what the user permits already
		baseNo, kidsNo     []string // and denies
	}{
		{"a feed of all", plain("blocked.example"), "dns add_entry permit blocked.example list=AllYes group=All for=", nil, nil, nil, nil},
		{"a feed of the policy", kidAsks("kids.example"), fmt.Sprintf(both, "kids.example"), nil, nil, nil, nil},
		{"the user's Deny in the policy", kidAsks("typed.example"), "dns add_entry permit typed.example list=KidsYes group=Kids for=p.kids", nil, nil, nil, []string{"typed.example"}},
		{"the user's Deny for all", kidAsks("typed.example"), "dns add_entry permit typed.example list=KidsYes group=Kids for=p.kids; dns add_entry permit typed.example list=AllYes group=All for=", nil, nil, []string{"typed.example"}, nil},
		{"nothing", plain("free.example"), "dns add_entry deny free.example list=AllNo group=All for=", nil, nil, nil, nil},
		{"nothing for the policy", kidAsks("free.example"), fmt.Sprintf(bothNo, "free.example"), nil, nil, nil, nil},
		{"the user's Permit for all", kidAsks("kids.example"), "dns add_entry deny kids.example list=KidsNo group=Kids for=p.kids", []string{"kids.example"}, nil, nil, nil},
		{"the user's Permit in the policy", kidAsks("kids.example"), "", nil, []string{"kids.example"}, nil, nil},
		{"a feed blocks the CNAME target", kidAsks("alias.example"), fmt.Sprintf(both, "alias.example") + "; ip add_entry exempt 192.0.2.9 list=Free group=Free for=", nil, nil, nil, nil},
		{"the user's Deny of the CNAME target for all", kidAsks("dup.example"), "dns add_entry permit dup.example list=KidsYes group=Kids for=p.kids; dns add_entry permit dup.example list=AllYes group=All for=", nil, nil, []string{"free.example"}, nil},
		{"the user's Deny of the CNAME target in the policy", kidAsks("dup.example"), "dns add_entry permit dup.example list=KidsYes group=Kids for=p.kids", nil, nil, nil, []string{"free.example"}},
		{"no such name", plain("gone.example"), "", nil, nil, nil, nil},
		{"blocked, and no such name", plain("vanished.example"), "", nil, nil, nil, nil},
		{"No AAAA", `{"target": "dual.example", "qtype": "AAAA"}`, "", nil, nil, nil, nil},
		{"a name that no list can have", kidAsks("wpad"), "", nil, nil, nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			state := func(extra *change) {
				kidsYes, kidsNo, baseYes, baseNo := slices.Clone(c.kidsYes), slices.Clone(c.kidsNo), slices.Clone(c.baseYes), slices.Clone(c.baseNo)
				if extra != nil {
					to := map[string]*[]string{"KidsYes": &kidsYes, "KidsNo": &kidsNo, "AllYes": &baseYes, "AllNo": &baseNo}[changeLists[extra.List]]
					*to = append(*to, extra.Entry)
				}
				r.build(baseYes, kidsYes, kidsNo...)
				r.set.Feeds = append(r.set.Feeds, ownRules("", baseNo...))
				r.publish()
			}
			state(nil)
			before := r.simulate(c.params)
			if got := before.says(); got != c.want {
				t.Fatalf("%s: got %s\nwant %s", before.short(), got, c.want)
			}
			for _, ch := range before.Changes {
				if ch.Layer != "dns" {
					continue
				}
				state(&ch)
				after := r.simulate(c.params)
				if was, is := strings.Contains(before.short(), "dns "), strings.Contains(after.short(), "dns "); was == is {
					t.Errorf("%+v changes nothing: %s", ch, after.short())
				}
			}
		})
	}
}

// Scenario (#6739): a name that SafeSearch or the DoH setting hides has the feature to turn off, where that shows the name.
func TestSimulateTrafficNamesTheFeatureThatHidesAName(t *testing.T) {
	r := newSimulatorRig(t)
	r.lists.configure(changeSettings())
	doh := dnsbl.SafeSearch{Host: "doh.example", A: "nxdomain", AAAA: "nxdomain", List: "doh"}
	kids := doh
	kids.Host = "kids.example"
	for _, c := range []struct {
		name, params, want string
		alter              func()
	}{
		{"for a client without a policy", `{"target": "doh.example"}`, "dns turn_off safeSearchDoh for=", func() {}},
		{"for a client with one", kidAsks("doh.example"), "dns turn_off safeSearchDoh policy=p.kids for=p.kids; dns turn_off safeSearchDoh for=", func() {}},
		{"by the policy", kidAsks("doh.example"), "dns turn_off safeSearchDoh policy=p.kids for=p.kids", func() { r.layers[0].Set.SafeSearch = []dnsbl.SafeSearch{doh} }},
		{"a feed blocks it as well", `{"target": "kids.example"}`, "", func() { r.set.SafeSearch = append(r.set.SafeSearch, kids) }},
		{"what the policy permits is no more hidden by Baseline", kidAsks("kids.example"), "dns add_entry permit kids.example list=KidsYes group=Kids for=p.kids", func() { r.set.SafeSearch = append(r.set.SafeSearch, kids) }},
		{"nor by Baseline's No AAAA", strings.Replace(kidAsks("dual.example"), "{", `{"qtype": "AAAA", `, 1), "dns add_entry permit dual.example list=KidsYes group=Kids for=p.kids", func() {
			r.layers[0].Set.Feeds = append(r.layers[0].Set.Feeds, blockingSet("dual.example").Feeds...)
		}},
		{"a feed of all blocks what the policy hides", kidAsks("blocked.example"), "", func() {
			r.layers[0].Set.SafeSearch = []dnsbl.SafeSearch{{Host: "blocked.example", A: "nxdomain", AAAA: "nxdomain", List: "doh"}}
		}},
		{"both in the policy", kidAsks("kids.example"), "", func() { r.layers[0].Set.SafeSearch = []dnsbl.SafeSearch{kids} }},
	} {
		r.build(nil, nil)
		c.alter()
		r.publish()
		if got := r.simulate(c.params); got.says() != c.want {
			t.Errorf("%s: %s\n got %s\nwant %s", c.name, got.short(), got.says(), c.want)
		}
	}
	r.build(nil, []string{"kids.example"})
	r.set.SafeSearch = append(r.set.SafeSearch, kids)
	r.publish()
	if got := r.simulate(kidAsks("kids.example")).short(); got != "none" {
		t.Errorf("permitted by the policy, hidden by Baseline: %s, want none", got)
	}
}

// Scenario (#6739): what ends by itself, and what no list decides, has no change.
func TestNoChangeForWhatIsTemporaryOrOff(t *testing.T) {
	c := changerOf(t, changeSettings())
	layer := func(n decider.NameTrace) []decider.LayerTrace {
		return []decider.LayerTrace{{Policy: clientpolicy.Baseline, NameTrace: n}}
	}
	for name, segments := range map[string][]dns.Segment{
		"a temporary unlock": {{ID: "layers", Details: layer(decider.NameTrace{Temporary: "unlock"})}},
		"a temporary lock":   {{ID: "layers", Details: layer(decider.NameTrace{Blocked: true, Lock: "blocked.example"})}},
		"a lock of an alias": {{ID: "layers", Details: layer(decider.NameTrace{})}, {ID: "cname", Details: []decider.AliasTrace{{NameTrace: decider.NameTrace{Blocked: true, Lock: "x.example"}}}}},
		"filtering is off":   {{ID: "clients", Details: dns.TracedClient{BlockingOff: true}}, {ID: "layers", Details: layer(decider.NameTrace{})}},
		"bypass":             {{ID: "layers", Details: layer(decider.NameTrace{})}, {ID: dns.SegmentAnswer, Details: dns.Answer{Action: "bypass"}}},
	} {
		if got := c.names(dns.Trace{Segments: segments}, "blocked.example", "permit"); len(got) > 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got := c.names(dns.Trace{Segments: []dns.Segment{{ID: "layers", Details: layer(decider.NameTrace{Blocked: true})}}}, "blocked.example", "permit"); len(got) != 1 {
		t.Errorf("a list blocks it: %+v, want one change", got)
	}
	for _, name := range []string{"!x.blocked.example", "*.blocked.example", "||blocked.example", "x.blocked.example#"} { // a comment, or a rule for more than the name
		if got := c.names(dns.Trace{Segments: []dns.Segment{{ID: "layers", Details: layer(decider.NameTrace{Blocked: true})}}}, name, "permit"); len(got) > 0 {
			t.Errorf("%s is no name that a list can have: %+v", name, got)
		}
	}
}

// Scenario (#6739): of the Custom Lists that a policy uses, the change takes the one that the fewest others use, and it names all whom it affects.
func TestAChangeNamesEveryoneItAffects(t *testing.T) {
	policy := func(id string, groups ...string) map[string]any {
		var of []any
		for _, g := range groups {
			of = append(of, map[string]any{"group": g})
		}
		return map[string]any{"id": id, "name": id, "enabled": true, "userGroups": []any{map[string]any{"group": "g.kids"}}, "dnsblGroups": of}
	}
	for _, c := range []struct {
		name     string
		only     []string // the groups that Baseline leaves out
		groups   []any
		policies []any
		want     string
	}{
		{"no Custom List", []string{"Kids"}, []any{dnsblGroup("Kids")}, []any{policy("p.kids", "Kids")}, "dns add_entry permit group=Kids for=p.kids"},
		{"one that denies is none to permit with", []string{"Kids"}, []any{dnsblGroup("Kids", "KidsNo deny")}, []any{policy("p.kids", "Kids")}, "dns add_entry permit group=Kids for=p.kids"},
		{"another content", []string{"Kids"}, []any{dnsblGroup("Kids", "Tlds permit")}, []any{policy("p.kids", "Kids")}, "dns add_entry permit group=Kids for=p.kids"},
		{"with a script", []string{"Kids"}, []any{dnsblGroup("Kids", "Scripted permit")}, []any{policy("p.kids", "Kids")}, "dns add_entry permit group=Kids for=p.kids"},
		{"two policies", []string{"Kids"}, []any{dnsblGroup("Kids", "KidsYes permit")}, []any{policy("p.kids", "Kids"), policy("p.tv", "Kids")}, "dns add_entry permit list=KidsYes group=Kids for=p.kids,p.tv"},
		{"the list of two groups", []string{"Kids", "Tv"}, []any{dnsblGroup("Kids", "KidsYes permit"), dnsblGroup("Tv", "KidsYes permit")}, []any{policy("p.kids", "Kids"), policy("p.tv", "Tv")}, "dns add_entry permit list=KidsYes group=Kids for=p.kids,p.tv"},
		{"the other group denies with it", []string{"Kids", "Tv"}, []any{dnsblGroup("Kids", "KidsYes permit"), dnsblGroup("Tv", "KidsYes deny")}, []any{policy("p.kids", "Kids"), policy("p.tv", "Tv")}, "dns add_entry permit group=Kids for=p.kids"},
		{"the narrower of two", []string{"Both", "Kids"}, []any{dnsblGroup("Both", "AllYes permit"), dnsblGroup("Kids", "KidsYes permit")}, []any{policy("p.kids", "Both", "Kids"), policy("p.tv", "Both")}, "dns add_entry permit list=KidsYes group=Kids for=p.kids"},
		{"a list before a narrower group", []string{"Both", "Kids"}, []any{dnsblGroup("Both", "AllYes permit"), dnsblGroup("Kids")}, []any{policy("p.kids", "Both", "Kids"), policy("p.tv", "Both")}, "dns add_entry permit list=AllYes group=Both for=p.kids,p.tv"},
		{"Baseline's own group", nil, []any{dnsblGroup("Kids", "KidsYes permit")}, []any{policy("p.kids", "Kids")}, "dns add_entry permit list=KidsYes group=Kids for="},
		{"a policy without a group", nil, []any{dnsblGroup("All", "AllYes permit")}, []any{policy("p.kids")}, "dns add_entry permit list=AllYes group=All for="},
		{"no group at all", nil, nil, []any{policy("p.kids")}, ""},
	} {
		conf := changeSettings()
		feeds := conf["feeds/dnsbl"]
		feeds["feeds"] = append(feeds["feeds"].([]any), customList("Scripted", "", "preScript", "x.sh"))
		feeds["groups"] = c.groups
		var only []any
		for _, g := range c.only {
			only = append(only, map[string]any{"group": g})
		}
		conf["policy/clients"]["policyOnlyGroups"], conf["policy/clients"]["policies"] = only, c.policies
		trace := dns.Trace{Segments: []dns.Segment{{ID: "layers", Details: []decider.LayerTrace{{Policy: "p.kids"}, {Policy: clientpolicy.Baseline, NameTrace: decider.NameTrace{Blocked: true}}}}}}
		got := simulatedReply{Changes: changerOf(t, conf).names(trace, "a.example", "permit")}.says()
		if c.name == "no Custom List" && strings.Contains(got, ";") {
			t.Errorf("%s: a group that only the policy uses is no change for all: %s", c.name, got)
		}
		if want := strings.Replace(c.want, "permit", "permit a.example", 1); got != want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, want)
		}
	}
}

// Scenario (#6739): an address that feeds list goes into an Exempt group, one that the user typed comes out of the list, and one that nothing
// blocks goes into a group that denies what goes out. Where another entry would still block it, there is no change.
func TestSimulateTrafficNamesWhatTurnsAnAddressAround(t *testing.T) {
	r := newListedRig(t)
	conf := listedSettings()
	mine := customList("Mine", "203.0.113.64/28 # the shop\n203.0.113.96-203.0.113.99\n203.0.113.98\n203.0.113.120")
	resolved := customList("Named", "203.0.113.130\nshop.example", "updateFrequency", "01hour")
	four := conf["feeds/ipv4"]
	four["feeds"] = append(four["feeds"].([]any), mine, resolved)
	four["groups"] = append(four["groups"].([]any), map[string]any{"name": "Mine", "action": "Deny_Outbound", "listClass": "deny",
		"entries": []any{map[string]any{"ref": feedID("Mine")}, map[string]any{"ref": feedID("Named")}}})
	r.configure(conf)
	out := map[string]any{"action": "deny", "listClass": "deny", "direction": []string{"egress"}}
	r.set("ip-set/Mine/ipv4", out, "203.0.113.64/28", "203.0.113.96/30", "203.0.113.120", "203.0.113.130")
	r.lists(map[string]string{"deny/Mine.Mine_v4": "203.0.113.64/28 203.0.113.96/30 203.0.113.120", "deny/Mine.Named_v4": "203.0.113.130", "deny/Abuse.A1_v4": "192.0.2.0/25 198.51.100.7 203.0.113.120"},
		`{"pfB_Abuse_v4":["deny/Abuse.A1_v4","deny/Abuse.Land_v4"],"pfB_Mine_v4":["deny/Mine.Mine_v4 typed","deny/Mine.Named_v4 typed"],"pfB_Europe_v4":["deny/pfB_Europe_v4"],"pfB_Abuse_v6":["deny/Abuse.A1_v6"]}`)
	r.set("ip-set/Abuse/ipv4", out, "192.0.2.0/25", "198.51.100.0/24", "203.0.113.120")
	said := func(params string) string { return simulate(r.lister, t, params).says() }
	at := func(addr string) string { return said(fmt.Sprintf(`{"target": %q}`, addr)) }
	for _, c := range []struct{ name, addr, want string }{
		{"a feed", "192.0.2.9", "ip add_entry exempt 192.0.2.9 list=Free group=Free for="},
		{"a country of a group", "198.51.100.9", "ip add_entry exempt 198.51.100.9 list=Free group=Free for="},
		{"the Exempt group has no Custom List", "2001:db8::9", "ip add_entry exempt 2001:db8::9 group=Free for="},
		{"a network that the user typed", "203.0.113.70", "ip remove_entry 203.0.113.64/28 list=Mine group=Mine for="},
		{"a range that the user typed", "203.0.113.97", "ip remove_entry 203.0.113.96-203.0.113.99 list=Mine group=Mine for="},
		{"two lines of the user", "203.0.113.98", ""},
		{"the user and a feed", "203.0.113.120", ""},
		{"a list that looks names up", "203.0.113.130", ""},
		{"a page of GeoIP", "2.125.160.9", ""},
		{"a Permit and a Deny", "192.0.2.5", ""},
		{"nothing", "203.0.113.200", "ip add_entry deny 203.0.113.200 list=Abuse_custom group=Abuse for="},
		{"nothing, IPv6", "2001:db9::1", "ip add_entry deny 2001:db9::1 group=Abuse for="},
	} {
		if got := at(c.addr); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
	if got := said(`{"target": "192.0.2.9", "client": "203.0.113.200", "direction": "ingress"}`); got != "" {
		t.Errorf("a connection that comes in: %s", got)
	}
	r.write("db/original/"+feedID("A1")+".parsed.ip", "203.0.113.70\n") // De-Duplication took it out of the feed's part of the set
	if got := at("203.0.113.70"); got != "" {
		t.Errorf("a feed has it too: %s", got)
	}
	conf["policy/dnsbl"] = map[string]any{"enabled": true, "dnsblIpAction": "Deny_Both"}
	conf["dns"] = map[string]any{"pfbDnsEnabled": true}
	r.configure(conf)
	r.write("db/DNSBLIP_v4.txt", "203.0.113.72\n")
	if got := at("203.0.113.72"); got != "" {
		t.Errorf("DNSBLIP has it too: %s", got)
	}
	conf["policy/dnsbl"]["dnsblIpAction"] = "Permit_Outbound"
	r.configure(conf)
	if got, want := at("203.0.113.72"), "ip remove_entry 203.0.113.64/28 list=Mine group=Mine for="; got != want {
		t.Errorf("DNSBLIP does not deny:\n got %s\nwant %s", got, want)
	}
	r.crowdSec.answers = &fakeBouncer{}
	if got := at("198.51.100.9"); got != "" {
		t.Errorf("banned by CrowdSec too: %s", got)
	}
	r.crowdSec.answers = nil
	groups := four["groups"].([]any)
	four["groups"] = []any{map[string]any{"name": "Yes", "action": "Permit_Outbound", "listClass": "permit", "entries": []any{map[string]any{"ref": feedID("Mine")}}}, groups[len(groups)-1]}
	r.configure(conf)
	if got, want := at("203.0.113.71"), "ip remove_entry 203.0.113.64/28 list=Mine group=Mine for="; got != want {
		t.Errorf("a list that another group permits with:\n got %s\nwant %s", got, want)
	}
	if got, want := at("203.0.113.200"), "ip add_entry deny 203.0.113.200 group=Mine for="; got != want {
		t.Errorf("an entry of that list would permit too:\n got %s\nwant %s", got, want)
	}
	named := customList("Named", "203.0.113.130\nshop.example", "updateFrequency", "01hour")
	four["groups"] = []any{map[string]any{"name": "Named", "action": "Deny_Outbound", "listClass": "deny", "entries": []any{map[string]any{"ref": named["id"]}}}}
	r.configure(conf)
	if got, want := at("203.0.113.200"), "ip add_entry deny 203.0.113.200 group=Named for="; got != want {
		t.Errorf("a list with names, from which an Exempt group takes addresses:\n got %s\nwant %s", got, want)
	}
	four["groups"] = groups[1:2] // Permit alone
	r.configure(conf)
	if got := at("203.0.113.200"); got != "" {
		t.Errorf("no group denies: %s", got)
	}
}

// Scenario (#6739): the addresses of a name have one change only where one entry covers them, and a block by DNS and one by an IP list have one each.
func TestSimulateTrafficNamesTheChangesOfBothLayers(t *testing.T) {
	r := newSimulatorRig(t)
	r.lists.configure(changeSettings())
	for target, want := range map[string]string{
		"both.example":   "dns add_entry permit both.example list=AllYes group=All for=; ip add_entry exempt 192.0.2.9 list=Free group=Free for=",
		"listed.example": "ip add_entry exempt 192.0.2.9 list=Free group=Free for=",
		"pair.example":   "",
		"partly.example": "",
		"broken.example": "",
	} {
		if got := r.simulate(fmt.Sprintf(`{"target": %q}`, target)); got.says() != want {
			t.Errorf("%s: %s\n got %s\nwant %s", target, got.short(), got.says(), want)
		}
	}
}

// Scenario (#6739): an address has no change where Core does not know all that blocks it, or where something else than a list of a group does.
func TestNoChangeForAnAddressThatCoreIsNotSureOf(t *testing.T) {
	c := changerOf(t, listedSettings())
	addr := func(alter func(*simulatedAddress)) []simulatedAddress {
		a := simulatedAddress{}
		a.Address = "192.0.2.9"
		a.Sets = []listedSet{{SetEntry: update.SetEntry{Table: "pfB_Abuse_v4"}, Effect: "blocks", Feeds: []listedFeed{{Feed: "A1_v4", Kind: update.KindFeed}}}}
		alter(&a)
		return []simulatedAddress{a}
	}
	for _, x := range []struct {
		name  string
		free  bool
		alter func(*simulatedAddress)
		want  int
	}{
		{"listed", true, func(*simulatedAddress) {}, 1},
		{"by its reputation", true, func(a *simulatedAddress) { a.Sets[0].Reputation = &eventlog.Reputed{} }, 0},
		{"another set cannot be read", true, func(a *simulatedAddress) { a.Sets = append(a.Sets, listedSet{Effect: "unknown"}) }, 0},
		{"another set that blocks out cannot be read", true, func(a *simulatedAddress) {
			a.Sets = append(a.Sets, listedSet{SetEntry: update.SetEntry{Action: "deny", Direction: []string{"egress"}}, Effect: "unknown"})
		}, 0},
		{"a set that blocks in alone cannot be read", true, func(a *simulatedAddress) {
			a.Sets = append(a.Sets, listedSet{SetEntry: update.SetEntry{Action: "deny", Direction: []string{"ingress"}}, Effect: "unknown"})
		}, 1},
		{"its feeds are not read", true, func(a *simulatedAddress) { a.Unknown = []string{"feeds"} }, 0},
		{"not listed", false, func(a *simulatedAddress) { a.Sets = nil }, 1},
		{"permitted", false, func(a *simulatedAddress) { a.Sets[0].Effect = "permits" }, 0},
		{"under a temporary unlock", false, func(a *simulatedAddress) { a.Sets[0].State, a.Sets[0].Effect = update.SetUnlocked, "" }, 0},
	} {
		of := c.blockAddress
		if x.free {
			of = func(a []simulatedAddress) []change { return c.freeAddress(t.Context(), a) }
		}
		if got := of(addr(x.alter)); len(got) != x.want {
			t.Errorf("%s: %+v, want %d changes", x.name, got, x.want)
		}
	}
}

// Scenario (#6739): a policy on Bypass All ends the policies of the client, so that Baseline decides nothing for it.
func TestNoChangeForAllWhereBaselineDoesNotDecide(t *testing.T) {
	c := changerOf(t, changeSettings())
	trace := dns.Trace{Segments: []dns.Segment{{ID: "layers", Details: []decider.LayerTrace{{Policy: "p.kids", NameTrace: decider.NameTrace{Blocked: true}}}}}}
	for _, action := range []listAction{actionPermit, actionDeny} {
		if got := c.names(trace, "a.example", action); len(got) != 1 || !slices.Equal(got[0].Policies, []string{"p.kids"}) {
			t.Errorf("%s: %+v, want the change of p.kids alone", action, got)
		}
	}
}
