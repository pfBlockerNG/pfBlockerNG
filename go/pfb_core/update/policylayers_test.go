package update

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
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
	var earlier map[string]map[string]any
	if err := json.Unmarshal([]byte(doc), &earlier); err != nil {
		t.Fatal(err)
	}
	return stored(t, earlier)
}

// stored is what Core holds of settings as an earlier version stored them, defaults included.
func stored(t *testing.T, earlier map[string]map[string]any) map[string]map[string]any {
	t.Helper()
	var given map[string]map[string]json.RawMessage
	if b, err := json.Marshal(converted(t, earlier)); err != nil || json.Unmarshal(b, &given) != nil {
		t.Fatalf("the settings are no document: %v", err)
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
	"permit":[{"domain":"ok.example"}],"deny":[{"domain":".bad.example"}],"permitRegex":[{"pattern":"^cdn"}],"regex":"on","denyRegex":[{"pattern":"^ads"}],
	"tldAllow":"on","tldAllowList":[{"tld":"com"}],"tldExclusions":[{"domain":"co.example"}],"top1m":"on","top1mCount":2,"top1mInclusions":[{"tld":"com"}],
	"noAaaa":"on","noAaaaList":[{"domain":".v4.example"}],"safeSearch":"on","logging":"nxdomain_log"}`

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
	if l.Set.Feeds[0].Top1m || l.Set.Feeds[1].LogFlag != "2" {
		t.Errorf("feeds %+v: the policy permits by TOP1M, whatever its groups say, and a group keeps its own logging", l.Set.Feeds)
	}
	for _, c := range []struct {
		what      string
		got, want any
	}{
		{"TOP1M", l.Set.Top1m, []string{"first.com", "second.com"}}, {"TOP1M on", l.Set.Top1mEnabled, true},
		{"permit", l.Set.Whitelist, []string{"ok.example"}}, {"deny", l.Deny, []string{".bad.example"}}, {"permit regex", l.PermitRegex, []string{"^cdn"}},
		{"logging", l.Set.BuiltinLogFlag, mechanismFlag("nxdomain_log")}, {"exclusions, as Baseline's", l.Set.TLDExclusions, []string{"base.example"}}, {"Wildcard Blocking, as Baseline's", l.Set.TLDWildcard, true}, {"off", l.Off, decider.Features(0)},
		{"TLD blacklist", len(l.Set.TLDBlacklist), 0}, {"the PSL", string(l.Set.PSL), testPSL},
		{"regex", l.Policy["regex"], true}, {"regex list", settingItems(l.Policy["regexList"], "pattern"), []string{"^ads"}},
		{"TLD Allow", l.Policy["tldAllow"], true}, {"TLDs", settingItems(l.Policy["tldAllowGtld"], "tld"), []string{"com"}},
		{"TLD Wildcard", l.DNS["tldWildcard"], true}, {"IDN", l.DNS["idnMode"], "off"}, {"CNAME", l.DNS["cnameValidation"], false},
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

// A feature that a policy turns off says so to the layers after it; one that falls through is off in the policy's own layer alone.
func TestAPolicySaysWhichFeaturesItTurnsOff(t *testing.T) {
	t.Parallel()
	s := dnsblTree(t)
	touch(t, filepath.Join(s.SafeSearchDir, "pfb_dnsbl.safesearch.conf"), `local-data: "www.search.example A 192.0.2.1"`+"\n")
	for setting, want := range map[string]decider.Features{`"noAaaa":"off"`: decider.FeatureNoAAAA, `"safeSearch":"off"`: decider.FeatureSafeSearch,
		`"safeSearchYoutube":"Disable"`: decider.FeatureYouTube, `"safeSearchDoh":"off"`: decider.FeatureDoH, `"tldAllow":"off"`: decider.FeatureTLDAllow,
		`"idnMode":"off"`: decider.FeatureIDN, `"cnameValidation":"off"`: decider.FeatureCNAME, `"top1m":"off"`: decider.FeatureTop1m,
		`"regex":"off"`: decider.FeatureRegex, `"noAaaa":"off","regex":"off"`: decider.FeatureNoAAAA | decider.FeatureRegex, `"tldWildcard":"off"`: 0} {
		lists := `"noAaaaList":[{"domain":"a.example"}],"denyRegex":[{"pattern":"^a"}],"tldAllowList":[{"tld":"com"}],"top1mInclusions":[{"tld":"com"}],"tldExclusions":[{"domain":"own.example"}]`
		_, policies, issues := s.policyLayers(clientSettings(t, `{"id":"p","name":"P","enabled":true,"userGroups":[{"group":"g"}],"deny":[{"domain":"x.example"}],`+lists+`,`+setting+`}`), publishedFeeds())
		l := policies.Layers[0]
		if l.Off != want || len(issues) > 0 {
			t.Errorf("%s: off %b, want %b; issues %v", setting, l.Off, want, issues)
		}
		if l.DNS["noAaaa"] != false || l.Policy["regex"] != false || l.Policy["tldAllow"] != false || l.DNS["idnMode"] != "off" || l.DNS["cnameValidation"] != false ||
			l.Set.Top1mEnabled || len(l.Set.SafeSearch) > 0 {
			t.Errorf("%s: the policy's own layer has a feature on: %v %v", setting, l.DNS, l.Policy)
		}
		if off := setting == `"tldWildcard":"off"`; l.Set.TLDWildcard == off || off && !slices.Equal(l.Set.TLDExclusions, []string{"own.example"}) {
			t.Errorf("%s: Wildcard Blocking %v with the exclusions %v", setting, l.Set.TLDWildcard, l.Set.TLDExclusions)
		}
	}
}

// A group that serves policies alone is not in Baseline; every other one is, new ones included.
func TestAPolicyOnlyGroupIsNotInBaseline(t *testing.T) {
	t.Parallel()
	base, policies, _ := dnsblTree(t).policyLayers(clientSettings(t, strings.Replace(kidsPolicy, `"top1m":"on"`, `"top1m":"off"`, 1),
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
	in["feeds/dnsbl"]["groups"] = slices.DeleteFunc(in["feeds/dnsbl"]["groups"].([]any), func(g any) bool { return str(g.(map[string]any), "name") == "UT1" }) // behind Core's back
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
	var open []string // as GetUpdateFailures answers them: the names apart, and no feed or group of their own
	for _, f := range (&updater{}).buildFailures(issues) {
		open = append(open, fmt.Sprint(f.Resource, f.Params, f.Feed, f.Group))
	}
	if want := []string{"policy/p.kidsmap[group:UT1 policy:Kids]", "policy/p.twomap[policy:Two]"}; !slices.Equal(open, want) {
		t.Errorf("open failures %q, want %q", open, want)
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

// Scenario (#5667): the apply gets the count of the regular expressions this Update's snapshot blocks by: Baseline's Regex List, the
// policies' own, and those of the feeds, each once however many policies have it. pfB-DNS still serves the previous snapshot then,
// so it cannot be asked. A snapshot without any says 0; one that is not written leaves the previous one served, so there is no count.
func TestTheApplyIsToldHowManyRegexesTheSnapshotHolds(t *testing.T) {
	t.Parallel()
	two := kidsPolicy + `,` + strings.NewReplacer("p.kids", "p.two", "Kids", "Two").Replace(kidsPolicy)
	for name, c := range map[string]struct {
		policies, more, folder string
		off                    bool // Baseline's Regex List
		feed                   []string
		want                   any
	}{
		"a group only a policy uses":            {policies: kidsPolicy, more: `,"policyOnlyGroups":[{"group":"Games"}]`, want: 4.0},
		"a group Baseline and two policies use": {policies: two, want: 4.0},
		"a group only two policies use":         {policies: two, more: `,"policyOnlyGroups":[{"group":"Games"}]`, want: 4.0},
		"none":                                  {off: true, feed: []string{}, want: 0.0},
		"a snapshot not written":                {policies: kidsPolicy, folder: "no such folder"},
	} {
		s := dnsblTree(t)
		s.Snapshot = filepath.Join(t.TempDir(), c.folder, "dnsbl.snapshot")
		if c.feed == nil {
			c.feed = []string{`^game[0-9]\.example$`, `^play[0-9]\.example$`}
		}
		stagedRegex(t, s, feedID("dnsbl", "Games_feed"), c.feed)
		in := clientSettings(t, c.policies, c.more)
		in["policy/dnsbl"]["regex"] = !c.off
		out, err := s.Build(t.Context(), DNSBLInput{Settings: in})
		if err != nil {
			t.Fatal(err)
		}
		written, err := apply.Encode(apply.Request{Trigger: "manual", Scope: "dnsbl", DNSBL: out.DNSBL})
		if err != nil {
			t.Fatal(err)
		}
		var request struct{ DNSBL map[string]any }
		if err := json.Unmarshal(written, &request); err != nil {
			t.Fatal(err)
		}
		if got := request.DNSBL["regexes"]; got != c.want {
			t.Errorf("%s: the request counts %v, want %v: %s", name, got, c.want, written)
		}
	}
}

// The Update builds the bypass list as the policy it becomes, though Core stores that only once it serves this Update's snapshot (issue #1617).
func TestAnUpdateBuildsTheBypassListAsAPolicy(t *testing.T) {
	for _, taken := range []bool{false, true} {
		fx := newLoopFixture(t)
		fx.settings["dns"]["groupPolicy"], fx.settings["dns"]["groupPolicyBypassList"] = true, []any{map[string]any{"cidr": "192.0.2.1"}}
		if taken {
			fx.settings["policy/clients"] = clientSettings(t, "")["policy/clients"]
			groups := fx.settings["policy/clients"]["userGroups"].([]any)
			fx.settings["policy/clients"]["userGroups"] = append(groups, map[string]any{"id": "user-group.migrated-dnsbl-bypass", "name": "Mine",
				"users": []any{}, "networks": []any{map[string]any{"network": "198.51.100.0/24"}}, "aliases": []any{}})
		}
		fx.reply(t)
		u := fx.updater(t, manual())
		for _, stage := range []func() error{u.snapshot, u.workList} {
			if err := stage(); err != nil {
				t.Fatal(err)
			}
		}
		policies := rows(u.snap["policy/clients"]["policies"])
		if built := len(policies) == 1 && policies[0]["bypassAll"] == true && policies[0]["enabled"] == true; built == taken {
			t.Errorf("with its ID taken (%v) the Update builds %v", taken, policies)
		}
		if reported := slices.ContainsFunc(u.issues, func(i apply.Issue) bool { return i.Code == "bypass_migration_refused" }); reported != taken {
			t.Errorf("with its ID taken (%v) the issues are %v", taken, u.issues)
		}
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
