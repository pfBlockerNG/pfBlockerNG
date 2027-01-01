package update

import (
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// exempt adds an Exempt group with a Custom Source of nets, all of one family, to settings, and the list that it was parsed to.
func exempt(t *testing.T, s IPSets, settings map[string]map[string]any, nets ...string) {
	t.Helper()
	if len(nets) == 0 {
		return
	}
	kind, stem, text := "feeds/ipv4", "exempt", strings.Join(nets, "\n")+"\n"
	if strings.Contains(text, ":") {
		kind, stem = "feeds/ipv6", "exempt_v6"
	}
	parsed(t, s, stem, text)
	feeds, _ := settings[kind]["feeds"].([]any)
	groups, _ := settings[kind]["groups"].([]any)
	settings[kind] = map[string]any{"feeds": append(slices.Clone(feeds), typedFeed("exempt", "Exempt_custom", text)),
		"groups": append(slices.Clone(groups), uses("Exempt", "Exempt", "none", "exempt"))}
}

// exempt is exempt for the settings of a loop, in the projection id.
func (fx *loopFixture) exempt(id, text string) {
	groups, _ := fx.settings[id]["groups"].([]any)
	fx.settings[id]["groups"] = append(groups, map[string]any{"name": "Exempt", "action": "Exempt", "listClass": "none", "updateFrequency": "01hour", "customList": text})
}

// Scenario: an Exempt group of a downloaded feed (issue #6162)
// GIVEN networks in a feed of an Exempt group, some of them wider than /8 or /32, and a Deny, a Permit and a Match group whose feeds hold them
// WHEN the sets are built with the filter for private and reserved addresses on and off
// THEN the Deny group alone loses the networks within the limits; the Exempt group has no set, and what it holds is no issue.
func TestAnExemptGroupOpensTheDenyListsAlone(t *testing.T) {
	t.Parallel()
	for _, filter := range []bool{true, false} {
		s := ipTree(t)
		groups4 := []any{group("Free", "Exempt", "none", "E"), group("D", "Deny_Both", "deny", "D"), group("P", "Permit_Both", "permit", "P"), group("M", "Match_Both", "match", "M")}
		groups6 := []any{group("Free", "Exempt", "none", "E"), group("D", "Deny_Both", "deny", "D")}
		settings := ipSettings(groups4, groups6)
		settings["ingest"]["reservedFilter"] = filter
		parsed(t, s, "E_v4", "192.0.2.1\n198.51.100.0/24\n16.0.0.0/7\n0.0.0.0\n")
		parsed(t, s, "E_v6", "2001:db8::1\n2001:db8:1::/48\n2a00::/31\n::\n")
		for _, name := range []string{"D_v4", "P_v4", "M_v4"} {
			parsed(t, s, name, "16.1.1.1\n192.0.2.1\n192.0.2.2\n198.51.100.7\n")
		}
		parsed(t, s, "D_v6", "2001:db8::1\n2001:db8::2\n2001:db8:1::7\n2a00::1\n")
		all := []string{"16.1.1.1", "192.0.2.1", "192.0.2.2", "198.51.100.7"}
		wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/D/ipv4": {"16.1.1.1", "192.0.2.2"}, "ip-set/P/ipv4": all, "ip-set/M/ipv4": all,
			"ip-set/D/ipv6": {"2001:db8::2", "2a00::1"}})
		out := build(t, s, IPInput{Settings: settings})
		for _, id := range []string{"ip-set/Free/ipv4", "ip-set/Free/ipv6"} {
			if r, ok := resourceOf(out, id); ok {
				t.Errorf("expected no set of an Exempt group, actual %+v", r)
			}
		}
		if len(out.Issues) > 0 {
			t.Errorf("expected no issue, actual %+v", out.Issues)
		}
	}
}

// GIVEN Deny groups of a feed, of a country, of a Custom List of addresses and of one with a domain name too, and a continent of the GeoIP tab, all with an
// address of an Exempt group WHEN the sets are built THEN all lose the address but the continent and the Custom List of addresses, as the help of the
// action says (group.action.help.exempt).
func TestAnExemptGroupOpensTheCountriesOfAGroupAndNoContinent(t *testing.T) {
	t.Parallel()
	for family, a := range map[string][]string{"ipv4": {"192.0.2.1", "192.0.2.2"}, "ipv6": {"2001:db8::1", "2001:db8::2"}} {
		s, suffix := ipTree(t), map[string]string{"ipv4": "_v4", "ipv6": "_v6"}[family]
		country, typed, names := group("Country", "Deny_Both", "deny", "ES"), group("Typed", "Deny_Both", "deny"), group("Names", "Deny_Both", "deny")
		country["feeds"].([]any)[0].(map[string]any)["format"] = "geoip"
		typed["customList"] = strings.Join(a, "\n")
		names["customList"], names["whoisConvert"] = "x", true // a domain name
		for _, list := range []string{"Feed", "ES", "Typed_custom", "Names_custom"} {
			parsed(t, s, list+suffix, strings.Join(a, "\n")+"\n")
		}
		continent := filepath.Join(s.Folders["deny"], "pfB_Europe"+suffix+".txt")
		touch(t, continent, strings.Join(a, "\n")+"\n")
		groups := map[string][]any{family: {group("Feed", "Deny_Both", "deny", "Feed"), country, typed, names}}
		settings := ipSettings(groups["ipv4"], groups["ipv6"])
		exempt(t, s, settings, a[0])
		build(t, s, IPInput{Settings: settings, GeoSets: []GeoSet{{Alias: "pfB_Europe" + suffix, Group: "Europe", Family: family, Action: "Deny_Both", ListClass: "deny", Path: continent, Changed: true}}})
		for name, want := range map[string][]string{"Feed": a[1:], "Country": a[1:], "Names": a[1:], "Typed": a, "Europe": a} {
			if got := body(t, s.Store, "ip-set/"+name+"/"+family); !slices.Equal(got, want) {
				t.Errorf("%s, %s: expected %q, actual %q", name, family, want, got)
			}
		}
	}
}

// WHEN an Exempt group is off, or its entry is THEN the Deny lists keep its networks.
func TestAnExemptGroupThatIsOffOpensNothing(t *testing.T) {
	t.Parallel()
	for name, off := range map[string]func(g map[string]any){
		"the group": func(g map[string]any) { g["action"] = "Disabled" },
		"its entry": func(g map[string]any) { rows(g["entries"])[0]["enabled"] = false },
	} {
		s := ipTree(t)
		parsed(t, s, "A_v4", "192.0.2.1\n")
		settings := ipSettings([]any{group("A", "Deny_Both", "deny", "A")}, nil)
		exempt(t, s, settings, "192.0.2.0/24")
		off(rows(settings["feeds/ipv4"]["groups"])[1])
		build(t, s, IPInput{Settings: settings})
		if got := body(t, s.Store, "ip-set/A/ipv4"); !slices.Equal(got, []string{"192.0.2.1"}) {
			t.Errorf("%s is off: expected 192.0.2.1 in the set, actual %q", name, got)
		}
	}
}

// Scenario: an Update with an Exempt group
// GIVEN an Exempt group of a downloaded feed and a Custom Source with comments
// WHEN an Update runs
// THEN their addresses are in no Deny set, the group is asked of the firewall nowhere, and nothing fails.
func TestAnUpdateDownloadsAndParsesWhatAnExemptGroupHolds(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.1\n93.184.216.2\n93.184.216.3\n93.184.216.4\n")
	touch(t, filepath.Join(fx.src, "E.txt"), "93.184.216.1\n")
	fx.settings["feeds/ipv4"]["groups"] = append(fx.settings["feeds/ipv4"]["groups"].([]any), map[string]any{"name": "Free", "action": "Exempt", "listClass": "none",
		"updateFrequency": "01hour", "customList": "# mine\n93.184.216.2 # the office", "feeds": []any{
			map[string]any{"header": "E", "state": "enabled", "format": "auto", "url": "file://" + filepath.Join(fx.src, "E.txt")}}})
	fx.reply(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	if failures, err := ReadFailures(fx.state); err != nil || len(failures) > 0 {
		t.Errorf("expected no failure, actual %+v, %v", failures, err)
	}
	fx.wantMembers(t, "after the Update", "ip-set/Abuse/ipv4", "93.184.216.3", "93.184.216.4", "93.184.217.1")
	if ids := strings.Join(requestIDs(fx.request(t)), " "); strings.Contains(ids, "Free") {
		t.Errorf("expected the apply to be asked for no set of the Exempt group, actual %s", ids)
	}
}

// GIVEN an Exempt group whose downloaded list has a network over the size limit WHEN the lists that lose an address are asked for
// THEN the network over the limit hides nothing, and one within it is told of, with the filter for reserved addresses off too.
func TestTheExemptListsFollowTheSizeLimits(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "A_v4", "16.1.1.1\n192.0.2.1\n")
	parsed(t, s, "E_v4", "16.0.0.0/7\n192.0.2.0/24\n")
	settings := ipSettings([]any{group("A", "Deny_Both", "deny", "A"), group("Free", "Exempt", "none", "E")}, nil)
	settings["ingest"]["reservedFilter"] = false
	wide, small := netip.MustParseAddr("16.1.1.1"), netip.MustParseAddr("192.0.2.1")
	got, err := ExemptLists(t.Context(), settings, s.FeedDirs["ipv4"], map[string]bool{"pfB_A_v4": true}, []netip.Addr{wide, small})
	if err != nil || len(got[wide]) != 0 || len(got[small]) != 1 || got[small][0].Entry != "192.0.2.1" {
		t.Errorf("expected the list of A for 192.0.2.1 alone, actual %+v, %v", got, err)
	}
}

// Scenario: what an Exempt group holds by the settings, before and after an Update parsed it
// GIVEN Custom Sources of Exempt groups whose parsed lists are missing or of another text
// WHEN the exempt networks are read
// THEN the typed addresses, networks and ranges are those of the text, within the size limits; a text with a domain name has the
// addresses of its parsed list too, and one with a script only those.
func TestTheTypedAddressesOfAnExemptGroupAreThoseOfTheSettings(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		kind, text, script, parsed, want string
	}{
		"not parsed yet":         {"ipv4", "# mine\n192.0.2.1 # office\n198.51.100.0/24\n10.0.0.0/7\n2001:db8::1\n", "", "", "192.0.2.1/32 198.51.100.0/24"},
		"IPv6":                   {"ipv6", "2001:db8::1\n2001:DB8:1::/48\n2001:db8::/31\n", "", "", "2001:db8:1::/48 2001:db8::1/128"},
		"a range":                {"ipv4", "192.0.2.1-192.0.2.4", "", "", "192.0.2.1/32 192.0.2.2/31 192.0.2.4/32"},
		"an earlier text parsed": {"ipv4", "192.0.2.1", "", "192.0.2.9\n", "192.0.2.1/32"},
		"a domain name":          {"ipv4", "192.0.2.1\nsite.example", "", "192.0.2.1\n203.0.113.5\n", "192.0.2.1/32 203.0.113.5/32"},
		"a script":               {"ipv4", "192.0.2.1", "ip_pre_mine.sh", "203.0.113.5\n", "203.0.113.5/32"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			f := typedFeed("free", "Free", c.text)
			f["preScript"] = c.script
			if c.parsed != "" {
				touch(t, filepath.Join(dir, "free.parsed.ip"), c.parsed)
			}
			got, err := exemptions(map[string]map[string]any{"feeds/" + c.kind: {"feeds": []any{f}, "groups": []any{uses("Free", "Exempt", "none", "free")}}}, c.kind, dir)
			nets := strings.Fields(got)
			slices.Sort(nets)
			if err != nil || strings.Join(slices.Compact(nets), " ") != c.want {
				t.Errorf("expected %s, actual %q, %v", c.want, nets, err)
			}
		})
	}
}

// GIVEN a feed that an Exempt group uses first WHEN an issue of it is filed
// THEN it names the set of the first group that has one, or else the feed: an Exempt group has no set.
func TestAnIssueOfAnExemptFeedNamesNoSetOfItsGroup(t *testing.T) {
	t.Parallel()
	for want, groups := range map[string][]any{
		"ip-set/D/ipv4":   {uses("Free", "Exempt", "none", "f"), uses("D", "Deny_Both", "deny", "f")},
		"feed/ipv4:Typed": {uses("Free", "Exempt", "none", "f")},
	} {
		u := &updater{}
		u.shared.set = feedset.Read(map[string]map[string]any{"feeds/ipv4": {"feeds": []any{typedFeed("f", "Typed", "192.0.2.1")}, "groups": groups}}, "")
		if got := u.listResource(u.shared.set.Lists[0]); got != want {
			t.Errorf("expected %s, actual %s", want, got)
		}
	}
}
