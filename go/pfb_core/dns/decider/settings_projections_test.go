package decider

import (
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/coretest"
)

// readProjections is what a module loads from Core's default projections under the given changes.
func readProjections(t *testing.T, changes func(dns, policy map[string]any)) (*pfbSettings, *snapshot) {
	t.Helper()
	dns, policy := coretest.Settings()
	changes(dns, policy)
	set, tables, err := (&pfbUnbound{}).settingsFromProjections(dns, policy, "")
	if err != nil {
		t.Fatalf("settingsFromProjections: %v", err)
	}
	return set, tables
}

func items(key string, values ...string) []any {
	list := []any{}
	for _, v := range values {
		list = append(list, map[string]any{key: v})
	}
	return list
}

// Core's defaults give the module's defaults, but for the two settings that are on in a Core that hosts pfB-DNS.
func TestTheDefaultProjectionsGiveTheModulesDefaults(t *testing.T) {
	set, tables := readProjections(t, func(_, _ map[string]any) {})
	want := newModuleSettings("")
	want.pythonEnable, want.pythonReply = true, true
	modDiff(t, "the default projections", *set, want)
	if len(tables.noAAAADB)+len(tables.gpListDB)+len(tables.gpNetDB)+tables.userRegexDB.len() != 0 {
		t.Errorf("the default projections fill a table: %+v", tables)
	}
}

// Each switch of the dns projection flips its own setting and no other: a wrong field mapping fails the row.
func TestEachSwitchOfTheDnsProjectionSetsItsOwnSetting(t *testing.T) {
	for name, field := range map[string]func(*pfbSettings) *bool{
		"metricsClientIp":       func(p *pfbSettings) *bool { return &p.metricsClientIp },
		"replyLogging":          func(p *pfbSettings) *bool { return &p.pythonReply },
		"tldWildcard":           func(p *pfbSettings) *bool { return &p.pythonTldWildcard },
		"pslIncludePrivate":     func(p *pfbSettings) *bool { return &p.pslIncludePrivate },
		"pslAllowPrivate":       func(p *pfbSettings) *bool { return &p.pslAllowPrivate },
		"idnBlockMalicious":     func(p *pfbSettings) *bool { return &p.pythonIdnBlockMalicious },
		"idnEscalateSuspicious": func(p *pfbSettings) *bool { return &p.pythonIdnEscalateSuspicious },
		"cnameValidation":       func(p *pfbSettings) *bool { return &p.pythonCname },
		"control":               func(p *pfbSettings) *bool { return &p.pythonControl },
		"regexCap":              func(p *pfbSettings) *bool { return &p.regexCap },
	} {
		before, _ := readProjections(t, func(_, _ map[string]any) {})
		got, _ := readProjections(t, func(dns, _ map[string]any) { dns[name] = !dns[name].(bool) })
		*field(before) = !*field(before)
		modDiff(t, name+" flipped", *got, *before)
	}
}

// The values that are no switch, and the two settings that depend on another one.
func TestTheProjectionsValuesReachTheirSettings(t *testing.T) {
	for _, c := range []struct {
		name    string
		changes func(dns, policy map[string]any)
		want    func(p *pfbSettings)
	}{
		{"the legacy control transport with DNSBL Control on", func(dns, _ map[string]any) { dns["control"], dns["controlLegacy"] = true, true },
			func(p *pfbSettings) { p.pythonControl, p.pythonControlLegacy = true, true }},
		{"the legacy control transport with DNSBL Control off", func(dns, _ map[string]any) { dns["controlLegacy"] = true }, func(*pfbSettings) {}},
		{"the PSL policies", func(dns, _ map[string]any) { dns["pslFeedPrivatePolicy"], dns["pslFeedIcannPolicy"] = "ignore", "apex" },
			func(p *pfbSettings) { p.pslFeedPrivatePolicy, p.pslFeedIcannPolicy = "ignore", "apex" }},
		{"IDN Blocking on", func(dns, _ map[string]any) { dns["idnMode"] = "on" },
			func(p *pfbSettings) { p.idnMode, p.pythonBlacklist = IdnModeAll, true }},
		{"IDN Blocking of confusables", func(dns, _ map[string]any) { dns["idnMode"] = "confusable" },
			func(p *pfbSettings) { p.idnMode, p.pythonBlacklist = IdnModeConfusable, true }},
		{"a decision cache size given in Go", func(dns, _ map[string]any) { dns["decisionCacheMax"] = 5000 }, func(p *pfbSettings) { p.decisiondbMax = 5000 }},
		{"one of Core's settings store", func(dns, _ map[string]any) { dns["decisionCacheMax"] = int64(5000) }, func(p *pfbSettings) { p.decisiondbMax = 5000 }},
		{"one decoded from JSON", func(dns, _ map[string]any) { dns["decisionCacheMax"] = float64(5000) }, func(p *pfbSettings) { p.decisiondbMax = 5000 }},
		{"TLD Allow, from all four lists in order", func(_, policy map[string]any) {
			policy["tldAllow"], policy["tldAllowBgtld"], policy["tldAllowItld"] = true, items("tld", "bank"), items("tld", "XN--P1AI")
			policy["tldAllowCctld"], policy["tldAllowGtld"] = items("tld", "nl"), items("tld", "com", "net")
		}, func(p *pfbSettings) {
			p.tldAllow, p.tldAllowList, p.pythonBlacklist = true, []string{"com", "net", "nl", "xn--p1ai", "bank"}, true
		}},
		{"TLD Allow with no TLD selected is off", func(_, policy map[string]any) { policy["tldAllow"] = true }, func(*pfbSettings) {}},
		{"TLDs selected with TLD Allow off", func(_, policy map[string]any) { policy["tldAllowGtld"] = items("tld", "com") }, func(*pfbSettings) {}},
	} {
		want, _ := readProjections(t, func(_, _ map[string]any) {})
		c.want(want)
		got, _ := readProjections(t, c.changes)
		modDiff(t, c.name, *got, *want)
	}
}

// Each list fills its table and turns its feature on while its switch is on, and does nothing while it is off.
func TestTheProjectionsListsFillTheirTablesWhileTheirSwitchIsOn(t *testing.T) {
	for _, on := range []bool{true, false} {
		set, tables := readProjections(t, func(dns, policy map[string]any) {
			dns["noAaaa"], dns["noAaaaList"] = on, items("domain", "exact.example", ".wild.example")
			dns["groupPolicy"], dns["groupPolicyBypassList"] = on, items("cidr", "192.0.2.7", "198.51.100.0/24", "2001:db8::/32")
			policy["regex"], policy["regexList"] = on, items("pattern", "# a comment", `^ads%[0-9]+\.# My ads`, `^x=;y$`)
		})
		if !on {
			if set.noAAAADB || set.gpListDB || set.pythonBlacklist || len(tables.noAAAADB)+len(tables.gpListDB)+len(tables.gpNetDB)+tables.userRegexDB.len() != 0 {
				t.Errorf("off: settings %+v, tables %+v; want nothing loaded", set, tables)
			}
			continue
		}
		if !set.noAAAADB || !set.gpListDB || !set.pythonBlacklist {
			t.Errorf("(noAAAA, Group Policy, blacklist) = (%v, %v, %v), want all on", set.noAAAADB, set.gpListDB, set.pythonBlacklist)
		}
		if want := map[string]bool{"exact.example": false, "wild.example": true}; !maps.Equal(tables.noAAAADB, want) {
			t.Errorf("noAAAA = %v, want %v", tables.noAAAADB, want)
		}
		if _, host := tables.gpListDB["192.0.2.7"]; !host || len(tables.gpListDB) != 1 {
			t.Errorf("the bypassed addresses = %v, want 192.0.2.7", tables.gpListDB)
		}
		if want := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8::/32")}; !slices.Equal(tables.gpNetDB, want) {
			t.Errorf("the bypassed networks = %v, want %v", tables.gpNetDB, want)
		}
		got := map[string]string{}
		for name, entry := range tables.userRegexDB.items() {
			got[name] = entry.re.String()
		}
		if want := map[string]string{"my_ads": `(?i)^ads%[0-9]+\.`, "regex_2": `(?i)^x=;y$`}; !reflect.DeepEqual(got, want) {
			t.Errorf("the Regex List = %q, want %q", got, want)
		}
	}
}

// Projections that lack a field, or hold one of another type, do not read: the error names the field, and no setting is given.
func TestProjectionsThatDoNotReadNameTheField(t *testing.T) {
	for want, change := range map[string]func(dns, policy map[string]any){
		"dns.idnMode":            func(dns, _ map[string]any) { delete(dns, "idnMode") },
		"dns.replyLogging":       func(dns, _ map[string]any) { dns["replyLogging"] = "on" },
		"dns.decisionCacheMax":   func(dns, _ map[string]any) { dns["decisionCacheMax"] = 1.5 },
		"dns.noAaaaList":         func(dns, _ map[string]any) { dns["noAaaaList"] = "a.example" },
		"policy/dnsbl.regexList": func(_, policy map[string]any) { policy["regexList"] = items("pattern", "a\nb") },
		"policy/dnsbl.tldAllow":  func(_, policy map[string]any) { delete(policy, "tldAllow") },
	} {
		dns, policy := coretest.Settings()
		change(dns, policy)
		if set, _, err := (&pfbUnbound{}).settingsFromProjections(dns, policy, ""); err == nil || set != nil || !strings.Contains(err.Error(), want+" is not ") {
			t.Errorf("settings %v, error %v; want an error that names %s", set, err, want)
		}
	}
	dns, _ := coretest.Settings()
	if _, _, err := (&pfbUnbound{}).settingsFromProjections(dns, nil, ""); err == nil {
		t.Error("no policy/dnsbl projection: no error")
	}
}
