package decider

import (
	"iter"
	"reflect"
	"strings"
	"testing"
)

// issue #5943: what the user defines, allow or block, outranks the feeds. The blocks of the settings (TLD Blacklist, TLD Allow, IDN
// Blocking) have a band of their own, below the user's explicit rules and above every feed's.

type settingCase struct {
	setting, name, original string // original: the name asked, when name is its CNAME target
	feeds                   map[string][]string
	white, unlock, regex    []string
	want, reported          string // want: blocked, opened (an allow lifted it), alert or unlisted; reported: the group that blocks it
}

func (c settingCase) decide(t *testing.T) *dnsblDecision {
	t.Helper()
	config := newBuildConfig()
	config.userWhitelist, config.userUnlock = c.white, c.unlock
	cfg := evCfg()
	switch c.setting {
	case "TLD Blacklist":
		config.tldWildcardBlacklist = []string{"xyz"}
	case "TLD Allow":
		cfg.tldAllow, cfg.tldAllowList = true, []string{"com"}
	case "IDN Always":
		cfg.idnMode = IdnModeAll
	case "IDN Confusable":
		cfg.idnMode = IdnModeConfusable
	case "IDN Confusable, alert only":
		cfg.idnMode, cfg.pythonIdnBlockMalicious = IdnModeConfusable, false
	default:
		t.Fatalf("unknown setting %q", c.setting)
	}
	var feeds []manifestFeed
	for _, name := range []string{"BLOCKS", "CUSTOM", "ALLOWS", "PERMIT", "CUSTOM PERMIT"} { // the order of the manifest
		if c.feeds[name] == nil {
			continue
		}
		feed := manifestFeed{raw: strings.Join(c.feeds[name], "\n"), feed: name, group: name, logFlag: "3"}
		switch name {
		case "CUSTOM":
			feed.provenance = "user"
		case "PERMIT":
			feed.mode = "permit"
		case "CUSTOM PERMIT":
			feed.mode, feed.provenance = "permit", "user"
		}
		feeds = append(feeds, feed)
	}
	r, err := build(buildManifest{feeds: feeds}, config, func(raw string) iter.Seq2[string, error] { return lineSeq(strings.Split(raw, "\n")) }, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.regex) > 0 {
		r.userRegexDB = dnsblCompileUserRegex(loadUserRegexEntries(strings.Join(c.regex, "\n")), false)
	}
	cfg.dataDB, cfg.zoneDB, cfg.whiteDB, cfg.regexDB = len(r.dataDB) > 0, len(r.zoneDB) > 0, len(r.whiteDB) > 0, r.regexDB.len() > 0
	cfg.allowRegexDB, cfg.userRegexDB, cfg.userAllowRegexDB = r.allowRegexDB.len() > 0, r.userRegexDB.len() > 0, r.userAllowRegexDB.len() > 0
	cfg.importantRules = r.importantRules || cfg.userRegexDB
	original := c.original
	if original == "" {
		original = c.name
	}
	return evaluateDomain(c.name, original, c.name[strings.LastIndexByte(c.name, '.')+1:], c.original != "", cfg, matcherContainers{
		dataDB: r.dataDB, zoneDB: r.zoneDB, whiteDB: r.whiteDB, regexDB: r.regexDB, allowRegexDB: r.allowRegexDB,
		userRegexDB: r.userRegexDB, userAllowRegexDB: r.userAllowRegexDB, feedGroupIndexDB: r.feedGroupIndexDB})
}

func (c settingCase) check(t *testing.T) {
	t.Helper()
	d := c.decide(t)
	got := "unlisted"
	switch {
	case d.isFound && d.inWhitelist:
		got = "opened"
	case d.isFound:
		got = "blocked"
	case d.idnAlert != nil:
		got = "alert"
	}
	if got != c.want {
		t.Errorf("%s: %s, want %s (reported by %s)", c.name, got, c.want, d.group)
	} else if c.reported != "" && d.group != c.reported {
		t.Errorf("%s: reported by %s, want %s", c.name, d.group, c.reported)
	}
	if got != "alert" && d.idnAlert != nil {
		t.Errorf("%s: an alert for a name that a list holds", c.name)
	}
}

func TestSettingBlocksOutrankFeedsAndYieldToTheUsersRules(t *testing.T) {
	for _, s := range []struct{ setting, name, group string }{
		{"TLD Blacklist", "shop.xyz", "DNSBL_TLD"},
		{"TLD Allow", "shop.ru", "DNSBL_TLD_Allow"},
		{"IDN Always", "xn--mnchen-3ya.de", "DNSBL_IDN"},
		{"IDN Confusable", "xn--pple-43d.com", "DNSBL_Homoglyph"},
	} {
		block, allow := "||"+s.name+"^", "@@||"+s.name+"^"
		regex := `/^[` + s.name[:1] + `]` + strings.ReplaceAll(s.name[1:], ".", `\.`) + `$/`
		type lists = map[string][]string
		for _, c := range []struct {
			label string
			settingCase
		}{
			{"the setting alone blocks", settingCase{want: "blocked", reported: s.group}},
			{"a feed's exception", settingCase{feeds: lists{"ALLOWS": {allow}}, want: "blocked", reported: s.group}},
			{"a feed's important exception", settingCase{feeds: lists{"ALLOWS": {allow + "$important"}}, want: "blocked", reported: s.group}},
			{"a feed's regex exception", settingCase{feeds: lists{"ALLOWS": {"@@" + regex}}, want: "blocked", reported: s.group}},
			{"a Permit source", settingCase{feeds: lists{"PERMIT": {s.name}}, want: "blocked", reported: s.group}},
			{"a feed blocks the name and another excepts it", settingCase{feeds: lists{"BLOCKS": {block}, "ALLOWS": {allow}}, want: "blocked", reported: s.group}},
			{"both feeds are important", settingCase{feeds: lists{"BLOCKS": {block + "$important"}, "ALLOWS": {allow + "$important"}}, want: "blocked", reported: s.group}},
			{"the Whitelist", settingCase{feeds: lists{"BLOCKS": {block}, "ALLOWS": {allow}}, white: []string{s.name}, want: "opened"}},
			{"an unlock on the Alerts tab", settingCase{feeds: lists{"ALLOWS": {allow}}, unlock: []string{s.name}, want: "opened"}},
			{"a Custom Source on Permit", settingCase{feeds: lists{"BLOCKS": {block + "$important"}, "CUSTOM PERMIT": {s.name}}, want: "opened"}},
			{"one Custom Source on Permit, one on Deny", settingCase{feeds: lists{"CUSTOM": {block}, "CUSTOM PERMIT": {s.name}}, want: "opened"}},
			{"a Custom Source on Permit over the Regex List", settingCase{feeds: lists{"CUSTOM PERMIT": {s.name}}, regex: []string{`^` + s.name[:3]}, want: "opened"}},
			{"a Custom Source's exception", settingCase{feeds: lists{"BLOCKS": {block}, "CUSTOM": {allow}}, want: "opened"}},
			{"a Custom Source's regex exception", settingCase{feeds: lists{"CUSTOM": {"@@" + regex}}, want: "opened"}},
			// the user's explicit block is the stronger one, so it is the one reported
			{"the Regex List", settingCase{feeds: lists{"ALLOWS": {allow}}, regex: []string{`^` + s.name[:3]}, want: "blocked", reported: "DNSBL_Regex"}},
			{"a Custom Source entry", settingCase{feeds: lists{"CUSTOM": {block}, "ALLOWS": {allow}}, want: "blocked", reported: "CUSTOM"}},
		} {
			c.setting, c.name = s.setting, s.name
			t.Run(s.setting+"/"+c.label, func(t *testing.T) { c.check(t) })
		}
	}
}

// A feed's list holds the name too, but nothing of the feed is left in what is reported: the setting answers as it does alone.
func TestASettingBlockIsReportedAsTheSettingsAlsoWhenAFeedHoldsTheName(t *testing.T) {
	for setting, name := range map[string]string{"TLD Allow": "shop.ru", "IDN Always": "xn--mnchen-3ya.de", "IDN Confusable": "xn--pple-43d.com"} {
		alone := settingCase{setting: setting, name: name}.decide(t)
		for _, block := range []string{"||" + name + "^", name} {
			both := settingCase{setting: setting, name: name, feeds: map[string][]string{"BLOCKS": {block}, "ALLOWS": {"@@||" + name + "^"}}}.decide(t)
			if !reflect.DeepEqual(both, alone) {
				t.Errorf("%s, a feed blocks %s: %+v, want %+v", setting, block, both, alone)
			}
		}
	}
}

func TestSettingBlocksLeaveOtherNamesToTheFeeds(t *testing.T) {
	type lists = map[string][]string
	for label, c := range map[string]settingCase{
		"a feed's exception opens a feed's block of an allowed TLD": {setting: "TLD Allow", name: "shop.com",
			feeds: lists{"BLOCKS": {"||shop.com^"}, "ALLOWS": {"@@||shop.com^"}}, want: "opened"},
		"a Permit source opens a feed's block": {setting: "IDN Always", name: "shop.com",
			feeds: lists{"BLOCKS": {"||shop.com^"}, "PERMIT": {"shop.com"}}, want: "opened"},
		"a name that Confusable reports only resolves": {setting: "IDN Confusable, alert only", name: "xn--pple-43d.com", want: "alert"},
		"and a feed's exception still opens it": {setting: "IDN Confusable, alert only", name: "xn--pple-43d.com",
			feeds: lists{"BLOCKS": {"||xn--pple-43d.com^"}, "ALLOWS": {"@@||xn--pple-43d.com^"}}, want: "opened"},
		"a feed's exception for an alias leaves its target blocked": {setting: "TLD Allow", name: "shop.ru", original: "alias.com",
			feeds: lists{"ALLOWS": {"@@||alias.com^"}}, want: "blocked", reported: "DNSBL_TLD_Allow"},
		"the Whitelist's alias covers its target": {setting: "TLD Allow", name: "shop.ru", original: "alias.com",
			feeds: lists{"ALLOWS": {"@@||other.com^"}}, white: []string{"alias.com"}, want: "opened"},
		"without a feed's exception the first match is the one reported": {setting: "TLD Allow", name: "shop.ru",
			feeds: lists{"BLOCKS": {"||shop.ru^"}}, want: "blocked", reported: "BLOCKS"},
	} {
		t.Run(label, func(t *testing.T) { c.check(t) })
	}
}

// A snapshot file of an older version has the user's rules at bands 5 and 6. Its allows open what a setting blocks, and its blocks hold.
func TestUserRulesOfAnOlderSnapshotFileOutrankTheSettings(t *testing.T) {
	cfg := evCfg()
	cfg.tldAllow, cfg.tldAllowList, cfg.importantRules, cfg.whiteDB, cfg.dataDB = true, []string{"com"}, true, true, true
	old := matcherContainers{whiteDB: map[string]whiteEntry{"open.ru": evWhite(false, true, 6), "both.ru": evWhite(false, true, 6)},
		dataDB: map[string]*blockEntry{"both.ru": evBlk("1", 0, 5), "shut.ru": evBlk("1", 0, 5)}, feedGroupIndexDB: evFG}
	for name, opened := range map[string]bool{"open.ru": true, "both.ru": true, "shut.ru": false, "other.ru": false} {
		if got := evEval(name, "ru", false, cfg, old); !got.isFound || got.inWhitelist != opened {
			t.Errorf("%s: isFound %v, opened %v, want true, %v", name, got.isFound, got.inWhitelist, opened)
		}
	}
	layer := matcherContainers{ownWhiteDB: map[string]whiteEntry{"alias.com": evWhite(false, true, 6)}, dataDB: map[string]*blockEntry{"t.com": evBlk("1", 0, 1)},
		feedGroupIndexDB: evFG}
	cfg.policyID = "guests"
	if got := evaluateDomain("t.com", "alias.com", "com", true, cfg, layer); !got.inWhitelist {
		t.Error("a policy's Permit for the alias no longer covers its target")
	}
}
