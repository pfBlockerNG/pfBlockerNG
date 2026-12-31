package update

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// requested is the ip-set and ip-aggregate resources of the last request the apply read, each as "id action direction".
func (fx *loopFixture) requested(t *testing.T) []string {
	t.Helper()
	var out []string
	list, _ := fx.request(t)["resources"].([]any)
	for _, r := range list {
		m := r.(map[string]any)
		if id := m["id"].(string); strings.HasPrefix(id, "ip-") {
			direction, _ := m["direction"].([]any)
			out = append(out, fmt.Sprint(id, " ", m["action"], " ", direction))
		}
	}
	slices.Sort(out)
	return out
}

// named is the sets Sets names for the fixture's settings as a load gives them, in the form of requested.
func (fx *loopFixture) named(t *testing.T) []string {
	t.Helper()
	var document map[string]map[string]json.RawMessage
	b, err := json.Marshal(converted(t, fx.settings))
	if err != nil || json.Unmarshal(b, &document) != nil {
		t.Fatalf("the settings are no document: %v", err)
	}
	errs, _, values := settings.Check(settings.Production(), document, nil)
	if errs != nil {
		t.Fatalf("the settings do not load: %+v", errs)
	}
	var out []string
	for _, s := range Sets(values) {
		out = append(out, fmt.Sprint(s.Resource, " ", s.Action, " ", s.Direction))
	}
	slices.Sort(out)
	return out
}

// everySetKind gives the fixture settings of every kind of set, and of every reason a set is left out.
func (fx *loopFixture) everySetKind(t *testing.T) {
	t.Helper()
	custom := func(name, action, class, list string) map[string]any {
		return map[string]any{"name": name, "action": action, "listClass": class, "updateFrequency": "01hour", "customList": list}
	}
	v4 := fx.settings["feeds/ipv4"]["groups"].([]any) // Abuse, of two feeds
	for i, action := range []string{"Disabled", "Deny_Inbound", "Deny_Outbound", "Deny_Both", "Permit_Inbound", "Permit_Outbound",
		"Permit_Both", "Match_Inbound", "Match_Outbound", "Match_Both", "Alias_Deny", "Alias_Permit", "Alias_Match", "Alias_Native"} {
		class, _, _ := strings.Cut(strings.ToLower(strings.TrimPrefix(action, "Alias_")), "_")
		if action == "Disabled" {
			class = "deny"
		}
		v4 = append(v4, custom("By_"+action, action, class, fmt.Sprintf("93.184.218.%d", i+1)))
	}
	disabled := custom("Off", "Deny_Both", "deny", "")
	disabled["feeds"] = []any{map[string]any{"header": "Off", "state": "disabled", "url": "https://example.org/off"}}
	v4 = append(v4, disabled,
		custom("Classless", "Deny_Both", "none", "93.184.219.1"),
		custom("Deny_Aggregated", "Deny_Both", "deny", "93.184.219.2"), // a name no alias can hold
		custom("Africa", "Permit_Both", "permit", "93.184.219.3"),      // the continent's id
		custom("DNSBLIP", "Permit_Both", "permit", "93.184.219.4"),     // DNSBLIP's id
		custom("to clean", "Deny_Both", "deny", "93.184.219.5"),
		custom("!!!", "Deny_Both", "deny", "93.184.219.6")) // left out by a load
	fx.settings["feeds/ipv4"]["groups"] = v4
	fx.settings["feeds/ipv6"] = map[string]any{"groups": []any{custom("Six", "Deny_Outbound", "deny", "2606:4700::1"),
		custom("Abuse", "Alias_Permit", "permit", "2606:4700::2")}}
	var continentGroups []any
	for _, name := range continents {
		g := map[string]any{"name": name}
		switch name {
		case "pfB_Africa":
			g["action"], g["listClass"], g["countriesV4"], g["countriesV6"] = "Deny_Inbound", "deny", codes([]string{"ZA"}), codes([]string{"ZA"})
		case "pfB_Europe": // no IPv6 country
			g["action"], g["listClass"], g["countriesV4"] = "Alias_Match", "match", codes([]string{"FR"})
		case "pfB_Asia":
			g["action"], g["listClass"], g["countriesV4"] = "Disabled", "deny", codes([]string{"JP"})
		case "pfB_Oceania":
			g["action"], g["countriesV4"] = "Deny_Both", codes([]string{"AU"}) // of no list class
		}
		continentGroups = append(continentGroups, g)
	}
	fx.settings["feeds/geoip"] = map[string]any{"groups": continentGroups}
	fx.settings["policy/ip"]["aggregates"] = []any{map[string]any{"class": "permit"}, map[string]any{"class": "deny"}}
	fx.reply(t)
}

// #4839, the parity: WHEN a whole Update runs with every set's data there THEN the sets its apply is asked to load are the
// ones Sets names for the same settings: ids, actions and directions.
func TestAnUpdatePublishesExactlyTheSetsNamed(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	fx.everySetKind(t)
	cc := filepath.Join(fx.geoip, "cc")
	mkdirs(t, cc)
	for name, text := range map[string]string{".geoip_isos": "ZA\nFR\n", "ZA_v4.txt": "93.184.220.0/24\n", "ZA_v6.txt": "2606:4700:1::/48\n",
		"FR_v4.txt": "93.184.221.0/24\n"} {
		touch(t, filepath.Join(cc, name), text)
	}
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	got, want := fx.requested(t), fx.named(t)
	if !slices.Equal(got, want) {
		t.Errorf("the Update publishes:\n%s\nthe sets named:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, id := range []string{"ip-aggregate/deny/ipv6 alias_only []", "ip-aggregate/permit/ipv4 alias_only []", "ip-set/Africa/ipv4 deny [ingress]",
		"ip-set/Europe/ipv4 alias_only []", "ip-set/DNSBLIP/ipv4 deny [ingress]", "ip-set/Abuse/ipv6 alias_only []", "ip-set/toclean/ipv4 deny [egress ingress]"} {
		if !slices.Contains(want, id) { // both sides empty, or short of a kind, would be equal too
			t.Errorf("the sets named lack %s:\n%s", id, strings.Join(want, "\n"))
		}
	}
}

// #4839: WHEN an Update has no country data, or no DNSBL build has written DNSBLIP's lists THEN every set it publishes is
// still one Sets names, and the ones that lack their data are named though not published.
func TestAnUpdateWithoutDataPublishesOnlySetsNamed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, scope string
		missing     []string
	}{
		{"no country data", "both", []string{"ip-set/Africa/ipv6", "ip-set/Europe/ipv4"}},
		{"no country data and no DNSBL build", "ip", []string{"ip-set/Africa/ipv6", "ip-set/Europe/ipv4", "ip-set/DNSBLIP/ipv6"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			fx.everySetKind(t)
			if _, err := fx.run(t, Request{Trigger: "manual", Scope: tc.scope, Force: "none"}); err != nil {
				t.Fatal(err)
			}
			id := func(s string) string { id, _, _ := strings.Cut(s, " "); return id }
			got, named := fx.requested(t), fx.named(t)
			var ids []string
			for _, s := range named {
				ids = append(ids, id(s))
			}
			var published []string
			for _, s := range got {
				published = append(published, id(s))
				// a group that takes the id of a set whose data is not there yet stands in for it, with its own action
				standsIn := id(s) == "ip-set/Africa/ipv4" || id(s) == "ip-set/DNSBLIP/ipv4" && tc.scope == "ip"
				if want := id(s) + " permit [egress ingress]"; standsIn && s != want {
					t.Errorf("the Update publishes %q for the group that stands in, want %q", s, want)
				}
				if !slices.Contains(ids, id(s)) || !standsIn && !slices.Contains(named, s) {
					t.Errorf("the Update publishes %q, which is not named:\n%s", s, strings.Join(named, "\n"))
				}
			}
			if len(published) == 0 {
				t.Error("the Update publishes nothing")
			}
			for _, m := range tc.missing {
				if slices.Contains(published, m) || !slices.Contains(ids, m) {
					t.Errorf("%s: published %v, named %v; want named alone", m, slices.Contains(published, m), slices.Contains(ids, m))
				}
			}
		})
	}
}

// #4839: WHEN two configured groups take one id THEN it is named once, with the first one's action, as Build publishes it.
func TestAnIDTwoGroupsTakeIsNamedForTheFirst(t *testing.T) {
	t.Parallel()
	got := Sets(ipSettings([]any{group("Same", "Deny_Both", "deny", "A"), group("Same", "Permit_Inbound", "permit", "B")}, nil))
	if len(got) != 1 || got[0].Name != "pfB_Same_v4" || got[0].Action != "deny" || !slices.Equal(got[0].Direction, []string{"egress", "ingress"}) {
		t.Errorf("sets = %+v, want pfB_Same_v4 once, deny in both directions", got)
	}
}

// Scenario: an apply Update rebuilds a continent whose country list changed
//
//	Given the continent pfB_NAmerica built from the country list US_v4
//	When the country list changes and an apply Update runs
//	Then the continent's list holds the changed country list
func TestAnApplyUpdateRebuildsAChangedContinent(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	cc := filepath.Join(fx.geoip, "cc")
	mkdirs(t, cc)
	touch(t, filepath.Join(cc, ".geoip_isos"), "US\n")
	touch(t, filepath.Join(cc, "US_v4.txt"), "151.101.1.7\n")
	fx.settings["feeds/geoip"] = map[string]any{"groups": continentGroups()}
	fx.reply(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(cc, "US_v4.txt"), "151.101.1.7\n151.101.3.3\n")
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(fx.db, "deny", "pfB_NAmerica_v4.txt")); string(b) != "151.101.1.7\n151.101.3.3\n" {
		t.Errorf("the continent's list = %q, want the changed country list", b)
	}
}
