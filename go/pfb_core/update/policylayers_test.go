package update

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// clientSettings is every projection as Core holds it, with DNSBL on, the groups Ads, Games (both unbound) and Off, the Blacklist
// category provider UT1, and the Group Policies given as JSON members.
func clientSettings(t *testing.T, policies string, more ...string) map[string]map[string]any {
	t.Helper()
	group := func(name, action string) string {
		return `{"name":"` + name + `","action":"` + action + `","feeds":[{"header":"` + name + `_feed","url":"https://example.org/` + name + `"}]}`
	}
	doc := `{"feeds/dnsbl":{"groups":[` + group("Ads", "unbound") + `,` + group("Games", "unbound") + `,` + group("Off", "Disabled") + `]},
		"schedule":{"categoryUpdates":true,"categoryProviders":[{"id":"ut1","title":"UT1","selected":true,"categories":"adult"}]},
		"dns":{"tldWildcard":true,"cnameValidation":true,"idnMode":"on","noAaaa":true,"noAaaaList":[{"domain":"base.example"}],"pslAllowPrivate":true},
		"policy/dnsbl":{"enabled":true,"regex":true,"regexList":[{"pattern":"^base"}],"whitelist":[{"domain":"base.example"}]},
		"policy/clients":{"userGroups":[{"id":"g","name":"G","networks":[{"network":"192.0.2.0/24"}]}],"policies":[` + policies + `]` + strings.Join(more, "") + `}}`
	var given map[string]map[string]json.RawMessage
	if err := json.Unmarshal([]byte(doc), &given); err != nil {
		t.Fatal(err)
	}
	st, err := settings.Open(t.TempDir(), settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Initialize(t.Context(), given); err != nil {
		t.Fatal(err)
	}
	held := map[string]map[string]any{}
	for _, p := range settings.Production().Projections {
		if held[p.ID], err = st.GetClear(p.ID); err != nil {
			t.Fatal(err)
		}
	}
	held["dns"]["pfbDnsEnabled"] = true // the platform's own switch
	return held
}

const kidsPolicy = `{"id":"p.kids","name":"Kids","enabled":true,"userGroups":[{"group":"g"}],"dnsblGroups":[{"group":"Games"},{"group":"UT1"}],
	"permit":[{"domain":"ok.example"}],"deny":[{"domain":".bad.example"}],"permitRegex":[{"pattern":"^cdn"}],"denyRegex":[{"pattern":"^ads"}],
	"tldAllow":[{"tld":"com"}],"tldExclusions":[{"domain":"co.example"}],"top1m":true,"top1mCount":2,"top1mInclusions":[{"tld":"com"}],
	"noAaaaList":[{"domain":".v4.example"}],"safeSearch":true,"logging":"nxdomain_log"}`

// publishedFeeds is a set the Update published for the groups of clientSettings.
func publishedFeeds() dnsbl.Set {
	return dnsbl.Set{BuiltinLogFlag: "1", PSL: []byte(testPSL), TLDWildcard: true, TLDExclusions: []string{"base.example"}, Whitelist: []string{"base.example"}, Feeds: []dnsbl.Feed{
		{Name: "UT1_adult", Group: "DNSBL_UT1", LogFlag: "1", Rows: []string{"adult.example"}},
		{Name: "Ads_feed", Group: "DNSBL_Ads", LogFlag: "1", Rows: []string{"ads.example"}},
		{Name: "Games_feed", Group: "DNSBL_Games", LogFlag: "2", Rows: []string{"games.example"}},
	}}
}

func feedNames(set dnsbl.Set) (names []string) {
	for _, f := range set.Feeds {
		names = append(names, f.Name)
	}
	return names
}

// Issue #1621: each Group Policy that is on gets a layer with its own groups, rules and features, none of them Baseline's; what is one
// for the whole appliance stays (the private suffixes' switch here).
func TestEachGroupPolicyGetsALayerOfItsOwn(t *testing.T) {
	t.Parallel()
	s := dnsblTree(t)
	touch(t, filepath.Join(s.ListDir, "top-1m.csv"), "1,www.first.com\n2,other.org\n3,second.com\n4,third.com\n")
	touch(t, filepath.Join(s.SafeSearchDir, "pfb_dnsbl.safesearch.conf"), `local-data: "www.search.example A 192.0.2.1"`+"\n")
	in := clientSettings(t, kidsPolicy+`,{"id":"p.off","name":"Off","userGroups":[{"group":"g"}],"deny":[{"domain":"x.example"}]},
		{"id":"p.guests","name":"Guests","enabled":true,"userGroups":[{"group":"g"}],"bypassAll":true}`)
	base, policies, issues := s.policyLayers(in, publishedFeeds())
	layers := policies.Layers
	if len(issues) > 0 {
		t.Errorf("issues %v", issues)
	}
	if !reflect.DeepEqual(base, publishedFeeds()) {
		t.Errorf("Baseline changed: %+v", base)
	}
	if len(layers) != 2 || layers[0].ID != "p.kids" || layers[1].ID != "p.guests" || !layers[1].Bypass || layers[0].Bypass {
		t.Fatalf("layers %+v, want p.kids and p.guests, which bypasses all", layers)
	}
	l := layers[0]
	if got := feedNames(l.Set); !slices.Equal(got, []string{"UT1_adult", "Games_feed"}) {
		t.Errorf("feeds %v", got)
	}
	if !l.Set.Feeds[0].Top1m || l.Set.Feeds[1].LogFlag != "2" {
		t.Errorf("feeds %+v: TOP1M covers each group of the policy, and a group keeps its own logging", l.Set.Feeds)
	}
	for _, c := range []struct {
		what      string
		got, want any
	}{
		{"TOP1M", l.Set.Top1m, []string{"first.com", "second.com"}}, {"TOP1M on", l.Set.Top1mEnabled, true},
		{"permit", l.Set.Whitelist, []string{"ok.example"}}, {"deny", l.Deny, []string{".bad.example"}}, {"permit regex", l.PermitRegex, []string{"^cdn"}},
		{"logging", l.Set.BuiltinLogFlag, mechanismFlag("nxdomain_log")}, {"exclusions", l.Set.TLDExclusions, []string{"co.example"}},
		{"TLD blacklist", len(l.Set.TLDBlacklist), 0}, {"the PSL", string(l.Set.PSL), testPSL},
		{"regex", l.Policy["regex"], true}, {"regex list", settingItems(l.Policy["regexList"], "pattern"), []string{"^ads"}},
		{"TLD Allow", l.Policy["tldAllow"], true}, {"TLDs", settingItems(l.Policy["tldAllowGtld"], "tld"), []string{"com"}},
		{"TLD Wildcard", l.DNS["tldWildcard"], false}, {"IDN", l.DNS["idnMode"], "off"}, {"CNAME", l.DNS["cnameValidation"], false},
		{"noAAAA", l.DNS["noAaaa"], true}, {"noAAAA list", settingItems(l.DNS["noAaaaList"], "domain"), []string{".v4.example"}},
		{"private suffixes", l.DNS["pslAllowPrivate"], true},
	} {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s: %v, want %v", c.what, c.got, c.want)
		}
	}
	if len(l.Set.SafeSearch) == 0 || len(base.SafeSearch) > 0 {
		t.Errorf("SafeSearch of the policy %v, of Baseline %v", l.Set.SafeSearch, base.SafeSearch)
	}
	var clients clientpolicy.Config
	if err := json.Unmarshal(policies.Clients, &clients); err != nil || len(clients.Policies) != 3 || clients.Policies[1].Enabled ||
		clients.Groups[0].ID != "g" || !clients.DNSBLGroups["UT1"] || clients.DNSBLGroups["Off"] {
		t.Errorf("who the policies apply to: %+v, %v", clients, err)
	}
	if in["dns"]["idnMode"] != "on" || in["policy/dnsbl"]["tldAllow"] != false {
		t.Error("the Update's settings changed")
	}
}

// TOP1M is automated: it permits what a feed lists, and not what the administrator put in a group's Custom List.
func TestTOP1MLeavesACustomListAlone(t *testing.T) {
	t.Parallel()
	s := dnsblTree(t)
	touch(t, filepath.Join(s.ListDir, "top-1m.csv"), "1,first.com\n")
	set := publishedFeeds()
	set.Feeds = append(set.Feeds, dnsbl.Feed{Name: "Games_custom", Group: "DNSBL_Games", Provenance: "user", Top1m: true, Rows: []string{"first.com"}})
	_, policies, _ := s.policyLayers(clientSettings(t, kidsPolicy), set)
	for _, f := range policies.Layers[0].Set.Feeds {
		if f.Top1m != (f.Provenance != "user") {
			t.Errorf("%s: TOP1M %v", f.Name, f.Top1m)
		}
	}
}

// A group that serves policies alone is not in Baseline; every other one is, new ones included.
func TestAPolicyOnlyGroupIsNotInBaseline(t *testing.T) {
	t.Parallel()
	base, policies, _ := dnsblTree(t).policyLayers(clientSettings(t, strings.Replace(kidsPolicy, `"top1m":true`, `"top1m":false`, 1),
		`,"policyOnlyGroups":[{"group":"UT1"},{"group":"Games"}]`), publishedFeeds())
	if got := feedNames(base); !slices.Equal(got, []string{"Ads_feed"}) {
		t.Errorf("Baseline has %v", got)
	}
	if got := feedNames(policies.Layers[0].Set); !slices.Equal(got, []string{"UT1_adult", "Games_feed"}) {
		t.Errorf("the policy has %v", got)
	}
}

// A policy with a missing group is left out whole, and one without its TOP1M list is built without: the Update says both.
func TestAPolicyThatCannotBeBuiltWholeIsReported(t *testing.T) {
	t.Parallel()
	in := clientSettings(t, kidsPolicy+`,`+strings.NewReplacer("p.kids", "p.two", "Kids", "Two", `{"group":"UT1"}`, `{"group":"Ads"}`).Replace(kidsPolicy))
	in["schedule"]["categoryUpdates"] = false // behind Core's back
	_, policies, issues := dnsblTree(t).policyLayers(in, publishedFeeds())
	layers := policies.Layers
	if len(layers) != 1 || layers[0].ID != "p.two" || len(layers[0].Set.Top1m) > 0 {
		t.Errorf("layers %+v, want p.two alone, without a TOP1M list", layers)
	}
	var codes []string
	for _, i := range issues {
		codes = append(codes, i.Code+" "+i.Resource)
		if i.Code == "policy_group_missing" && !(strings.Contains(i.Message, `"Kids"`) && strings.Contains(i.Message, `"UT1"`)) {
			t.Errorf("the issue names neither the policy nor the group: %s", i.Message)
		}
	}
	if want := []string{"policy_group_missing policy/p.kids", "policy_top1m_missing policy/p.two"}; !slices.Equal(codes, want) {
		t.Errorf("issues %v, want %v", codes, want)
	}
}

// The DNSBL build writes the policies into the snapshot file and reports what they lack.
func TestTheDNSBLBuildWritesThePolicies(t *testing.T) {
	t.Parallel()
	s := dnsblTree(t)
	s.Snapshot = filepath.Join(t.TempDir(), "dnsbl.snapshot")
	staged(t, s, "Games_feed", "games.example")
	out, err := s.Build(t.Context(), DNSBLInput{Settings: clientSettings(t, kidsPolicy)})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(out.Issues, func(i apply.Issue) bool { return i.Code == "policy_top1m_missing" }) {
		t.Errorf("issues %+v", out.Issues)
	}
	if b, err := os.ReadFile(s.Snapshot); err != nil || !bytes.Contains(b, []byte("p.kids")) {
		t.Errorf("the snapshot file does not hold the policy: %v", err)
	}
}

// TOP1M is downloaded while any policy that is on uses it, also with Baseline's off.
func TestAPolicysTop1MIsDownloaded(t *testing.T) {
	t.Parallel()
	if !extrasSettings(clientSettings(t, kidsPolicy)).Top1M {
		t.Error("a policy uses TOP1M, and it is not downloaded")
	}
	if extrasSettings(clientSettings(t, strings.Replace(kidsPolicy, `"enabled":true`, `"enabled":false`, 1))).Top1M {
		t.Error("TOP1M is downloaded for a policy that is off")
	}
}

// An Update takes the Group Policies from the settings store with the rest: what its snapshot file holds comes from there.
func TestAnUpdateReadsTheStoredPolicies(t *testing.T) {
	fx := newLoopFixture(t)
	fx.settings["policy/clients"] = clientSettings(t, kidsPolicy)["policy/clients"]
	fx.reply(t)
	u := fx.updater(t, manual())
	for _, stage := range []func() error{u.snapshot, u.workList} {
		if err := stage(); err != nil {
			t.Fatal(err)
		}
	}
	if got := rows(u.snap["policy/clients"]["policies"]); len(got) != 1 || settingText(got[0], "id") != "p.kids" {
		t.Errorf("the Update reads the policies %v, want p.kids", got)
	}
}
