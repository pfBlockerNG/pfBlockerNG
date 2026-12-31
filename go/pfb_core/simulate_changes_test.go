package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// says is the changes of a reply in short.
func (s simulatedReply) says() string {
	var out []string
	for _, c := range s.Changes {
		var words []string
		for _, w := range []string{c.Layer, c.Code, c.Action, c.Feature, c.Entry} {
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

func (r *listedRig) configure(values map[string]map[string]any) {
	r.t.Helper()
	st, err := settings.Load(&csBackend{values: values}, settings.Production())
	if err != nil {
		r.t.Fatal(err)
	}
	r.lister.settings = st
}

// Scenario (#6739): the changes are those that work, and the narrowest comes first. Each is made, and the same traffic then ends the other way.
func TestSimulateTrafficNamesWhatTurnsADomainAround(t *testing.T) {
	simulatedHosts["dup.example"] = "free.example" // a CNAME
	t.Cleanup(func() { delete(simulatedHosts, "dup.example") })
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
