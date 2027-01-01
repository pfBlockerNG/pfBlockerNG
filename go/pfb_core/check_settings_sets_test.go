package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// geoipDocument is the feeds/geoip projection: every continent, each Disabled unless set holds its other fields.
func geoipDocument(set map[string]string) string {
	var groups []string
	for _, c := range []string{"Top", "Africa", "Antarctica", "Asia", "Europe", "NAmerica", "Oceania", "SAmerica", "PS"} {
		fields := `{"name":"pfB_` + c + `"`
		if f := set[c]; f != "" {
			fields += "," + f
		}
		groups = append(groups, fields+"}")
	}
	return `"feeds/geoip":{"groups":[` + strings.Join(groups, ",") + `]}`
}

// ipGroupWith is an IP group with the Custom Source of typedFeed, and typedFeed the list of the feeds that has it alone.
func ipGroupWith(name, action, class string) string {
	return fmt.Sprintf(`{"name":%q,"action":%q,"listClass":%q,"entries":[%s]}`, name, action, class, entryJSON("Typed"))
}

func typedFeed(text string) string {
	return `"feeds":[` + feedJSON("Typed", `"typed":true,"text":"`+text+`"`) + `]`
}

const dnsblipOn = `"dns":{"pfbDnsEnabled":true},"policy/dnsbl":{"enabled":true,"dnsblIpAction":"Deny_Both"}`

// setsOf is the sets --check-settings names for doc, which must pass, each as its JSON.
func setsOf(t *testing.T, doc string) []string {
	t.Helper()
	code, stdout, stderr := runCheckSettings(t, []string{"--check-settings"}, doc)
	if code != 0 {
		t.Fatalf("%s: exit %d, stdout %q, stderr %q; want 0", doc, code, stdout, stderr)
	}
	sets := []string{}
	for _, s := range report(t, stdout).Sets {
		sets = append(sets, string(s))
	}
	return sets
}

// #4839: the report names every firewall set the document needs, in resource order, though no data fills any of them: a
// continent, an IPv4 and an IPv6 group, DNSBLIP and an aggregate. The settings in force do not change the list: they only add whether each set is unchanged.
func TestCheckSettingsNamesTheFirewallSets(t *testing.T) {
	doc := `{` + geoipDocument(map[string]string{"Africa": `"action":"Permit_Inbound","listClass":"permit","countriesV4":[{"code":"ZA"}],"countriesV6":[{"code":"ZA"}]`}) + `,` +
		dnsblipOn + `,
		"policy/ip":{"aggregates":[{"class":"match"},{"class":"deny"}]},
		"feeds/ipv4":{"feeds":[` + feedJSON("Typed", `"typed":true,"text":"192.0.2.1"`) + `,` + feedJSON("Z", `"url":"https://example.org/z"`) + `],
		"groups":[{"name":"Zeta","action":"Deny_Inbound","listClass":"deny","entries":[` + entryJSON("Z") + `]},` +
		ipGroupWith("Abuse", "Deny_Inbound", "deny") + `]},
		"feeds/ipv6":{` + typedFeed("2001:db8::1") + `,"groups":[` + ipGroupWith("Six", "Match_Outbound", "match") + `]}}`
	want := []string{
		`{"name":"pfB_Deny_Aggregated_v4","family":"ipv4","resource":"ip-aggregate/deny/ipv4","action":"alias_only"}`,
		`{"name":"pfB_Deny_Aggregated_v6","family":"ipv6","resource":"ip-aggregate/deny/ipv6","action":"alias_only"}`,
		`{"name":"pfB_Match_Aggregated_v4","family":"ipv4","resource":"ip-aggregate/match/ipv4","action":"alias_only"}`,
		`{"name":"pfB_Match_Aggregated_v6","family":"ipv6","resource":"ip-aggregate/match/ipv6","action":"alias_only"}`,
		`{"name":"pfB_Abuse_v4","family":"ipv4","resource":"ip-set/Abuse/ipv4","action":"deny","direction":["ingress"]}`,
		`{"name":"pfB_Africa_v4","family":"ipv4","resource":"ip-set/Africa/ipv4","action":"permit","direction":["ingress"]}`,
		`{"name":"pfB_Africa_v6","family":"ipv6","resource":"ip-set/Africa/ipv6","action":"permit","direction":["ingress"]}`,
		`{"name":"pfB_DNSBLIP_v4","family":"ipv4","resource":"ip-set/DNSBLIP/ipv4","action":"deny","direction":["egress","ingress"]}`,
		`{"name":"pfB_DNSBLIP_v6","family":"ipv6","resource":"ip-set/DNSBLIP/ipv6","action":"deny","direction":["egress","ingress"]}`,
		`{"name":"pfB_Six_v6","family":"ipv6","resource":"ip-set/Six/ipv6","action":"match","direction":["egress"]}`,
		`{"name":"pfB_Zeta_v4","family":"ipv4","resource":"ip-set/Zeta/ipv4","action":"deny","direction":["ingress"]}`,
	}
	if got := setsOf(t, doc); !slices.Equal(got, want) {
		t.Errorf("sets:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	_, alone, _ := runCheckSettings(t, []string{"--check-settings"}, doc)
	for _, current := range []string{doc, `{}`} {
		code, stdout, stderr := checkAgainst(t, current, doc)
		unchanged := fmt.Sprintf(`,"unchanged":%t}`, current == doc)
		if n := strings.Count(stdout, unchanged); n != len(want) {
			t.Errorf("%d sets end in %s, want %d", n, unchanged, len(want))
		}
		stdout = strings.Replace(strings.ReplaceAll(stdout, unchanged, "}"), `,"crowdsecUnchanged":false`, "", 1)
		if code != 0 || stdout != alone {
			t.Errorf("with settings in force: exit %d, stdout %q, stderr %q; want 0 and the report without them", code, stdout, stderr)
		}
	}
}

// #4839: each action carries the action and the direction the apply's request gives it; an Alias_* action is alias_only,
// without a direction, whatever its list class.
func TestCheckSettingsNamesEachActionAndDirection(t *testing.T) {
	for action, want := range map[string]string{
		"Deny_Inbound": `"deny","direction":["ingress"]`, "Deny_Outbound": `"deny","direction":["egress"]`, "Deny_Both": `"deny","direction":["egress","ingress"]`,
		"Permit_Inbound": `"permit","direction":["ingress"]`, "Permit_Outbound": `"permit","direction":["egress"]`, "Permit_Both": `"permit","direction":["egress","ingress"]`,
		"Match_Inbound": `"match","direction":["ingress"]`, "Match_Outbound": `"match","direction":["egress"]`, "Match_Both": `"match","direction":["egress","ingress"]`,
		"Alias_Deny": `"alias_only"`, "Alias_Permit": `"alias_only"`, "Alias_Match": `"alias_only"`, "Alias_Native": `"alias_only"`,
	} {
		_, class, _ := strings.Cut(strings.ToLower(action), "alias_")
		if class == "" {
			class, _, _ = strings.Cut(strings.ToLower(action), "_")
		}
		got := setsOf(t, `{"feeds/ipv4":{`+typedFeed("192.0.2.1")+`,"groups":[`+ipGroupWith("A", action, class)+`]}}`)
		if w := []string{`{"name":"pfB_A_v4","family":"ipv4","resource":"ip-set/A/ipv4","action":` + want + `}`}; !slices.Equal(got, w) {
			t.Errorf("%s: sets %q, want %q", action, got, w)
		}
	}
}

// #4839: what an Update publishes no set for is not named; a name a load cleans is named clean, an entry it leaves out (a
// fault) is not named, and an id two groups take is named once, for the set Core builds itself.
func TestCheckSettingsNamesOnlyTheSetsAnUpdatePublishes(t *testing.T) {
	feeds := func(enabled string) string {
		return `{"feeds/ipv4":{"feeds":[` + feedJSON("F", `"url":"https://example.org/f"`) +
			`],"groups":[{"name":"A","action":"Deny_Both","listClass":"deny",` +
			`"entries":[` + entryJSON("F", `"enabled":`+enabled) + `]}]}}`
	}
	groups := func(g ...string) string {
		return `{"feeds/ipv4":{` + typedFeed("192.0.2.1") + `,"groups":[` + strings.Join(g, ",") + `]}}`
	}
	for _, tc := range []struct {
		name, doc string
		want      []string // each set's resource and action
	}{
		{"a Disabled group", groups(ipGroupWith("A", "Disabled", "deny")), nil},
		{"a group of no list class", groups(ipGroupWith("A", "Deny_Both", "none")), nil},
		{"a group whose only feed is disabled", feeds("false"), nil},
		{"a group whose only feed is enabled", feeds("true"), []string{"ip-set/A/ipv4 deny"}},
		{"a group without an entry", groups(`{"name":"A","action":"Deny_Both","listClass":"deny"}`), nil},
		{"a name no alias can hold", groups(ipGroupWith("Deny_Aggregated", "Deny_Both", "deny")), nil},
		{"DNSBLIP", `{` + dnsblipOn + `}`, []string{"ip-set/DNSBLIP/ipv4 deny", "ip-set/DNSBLIP/ipv6 deny"}},
		{"DNSBLIP Disabled", `{` + strings.Replace(dnsblipOn, "Deny_Both", "Disabled", 1) + `}`, nil},
		{"DNSBLIP with DNSBL off", `{` + strings.Replace(dnsblipOn, `"enabled":true`, `"enabled":false`, 1) + `}`, nil},
		{"DNSBLIP with pfB-DNS off", `{` + strings.Replace(dnsblipOn, `"pfbDnsEnabled":true`, `"pfbDnsEnabled":false`, 1) + `}`, nil},
		{"a continent with countries in one family", `{` + geoipDocument(map[string]string{"Asia": `"action":"Alias_Native","listClass":"native","countriesV6":[{"code":"JP"}]`}) + `}`,
			[]string{"ip-set/Asia/ipv6 alias_only"}},
		{"a Disabled continent, one without an action and one of no list class", `{` + geoipDocument(map[string]string{
			"Asia": `"action":"Disabled","listClass":"deny","countriesV4":[{"code":"JP"}]`, "Europe": `"listClass":"deny","countriesV4":[{"code":"FR"}]`,
			"Africa": `"action":"Deny_Both","countriesV4":[{"code":"ZA"}]`}) + `}`, nil},
		{"a name a load cleans", groups(ipGroupWith("a b-c", "Deny_Both", "deny")), []string{"ip-set/abc/ipv4 deny"}},
		{"a name a load leaves out", groups(ipGroupWith("!!!", "Deny_Both", "deny"), ipGroupWith("B", "Deny_Both", "deny")), []string{"ip-set/B/ipv4 deny"}},
		{"a continent's id a group takes too", `{` + geoipDocument(map[string]string{"Asia": `"action":"Permit_Both","listClass":"permit","countriesV4":[{"code":"JP"}]`}) + `,` +
			groups(ipGroupWith("Asia", "Deny_Both", "deny"))[1:], []string{"ip-set/Asia/ipv4 permit"}},
		{"DNSBLIP's id a group takes too", `{` + dnsblipOn + `,` + groups(ipGroupWith("DNSBLIP", "Permit_Both", "permit"))[1:],
			[]string{"ip-set/DNSBLIP/ipv4 deny", "ip-set/DNSBLIP/ipv6 deny"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, s := range setsOf(t, tc.doc) {
				_, rest, _ := strings.Cut(s, `"resource":"`)
				parts := strings.Split(rest, `"`)
				got = append(got, parts[0]+" "+parts[4])
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("sets %q, want %q", got, tc.want)
			}
		})
	}
}

// #4839: a document that does not pass names no set, though its groups alone would, with the settings in force too.
func TestCheckSettingsNamesNoSetOfARefusedDocument(t *testing.T) {
	held := `{"feeds/ipv4":{` + typedFeed("192.0.2.1") + `,"groups":[` + ipGroupWith("A", "Deny_Both", "deny") + `]}}`
	if got := setsOf(t, held); len(got) != 1 {
		t.Fatalf("before: sets %q, want the group's", got)
	}
	refused := strings.TrimSuffix(held, "}") + `,"dns":{"decisionCacheMax":1.5}}`
	code, stdout, stderr := runCheckSettings(t, []string{"--check-settings"}, refused)
	if code != 1 || !strings.HasSuffix(stdout, `"sets":[]}`+"\n") {
		t.Errorf("exit %d, stdout %q, stderr %q; want 1 and no set", code, stdout, stderr)
	}
	if code, stdout, stderr = checkAgainst(t, held, refused); code != 1 || !strings.HasSuffix(stdout, `"sets":[]}`+"\n") {
		t.Errorf("with settings in force: exit %d, stdout %q, stderr %q; want 1 and no set", code, stdout, stderr)
	}
}

// #4839: with settings in force, {} before there are any, no group gets in under a name whose set Core builds itself, which
// an Update without that set's data would publish with the group's own action: the document is refused and names no set.
func TestCheckSettingsRefusesAGroupUnderTheNameOfASetCoreBuilds(t *testing.T) {
	for _, name := range []string{"Top", "Africa", "Antarctica", "Asia", "Europe", "NAmerica", "Oceania", "SAmerica", "PS", "DNSBLIP"} {
		for _, family := range []string{"ipv4", "ipv6"} {
			text := map[string]string{"ipv4": "192.0.2.1", "ipv6": "2001:db8::1"}[family]
			for _, given := range []string{name, name[:1] + "-" + name[1:]} { // as it is, and as a load would clean to it
				doc := `{"feeds/` + family + `":{` + typedFeed(text) + `,"groups":[` + ipGroupWith(given, "Permit_Both", "permit") + `]}}`
				if got := setsOf(t, doc); len(got) != 1 || !strings.Contains(got[0], `"resource":"ip-set/`+name+`/`+family+`"`) {
					t.Errorf("%s %s without settings in force: sets %q, want the group's, as a load takes it", family, given, got)
				}
				code, stdout, stderr := checkAgainst(t, `{}`, doc)
				r := report(t, stdout)
				if code != 1 || len(r.FieldErrors) != 1 || r.FieldErrors[0].Field != "feeds/"+family+".groups[0].name" || len(r.Sets) != 0 {
					t.Errorf("%s %s over {}: exit %d, stdout %q, stderr %q; want 1, its name at fault and no set", family, given, code, stdout, stderr)
				}
			}
		}
	}
}

// #6821: the two tables of CrowdSec, which sets does not name, have an answer of their own. They are unchanged while the bouncer runs in
// both documents and gets the same from both.
func TestCheckSettingsTellsWhetherCrowdSecsTablesAreUnchanged(t *testing.T) {
	const on = `{"maintenance":{"enabled":true},"crowdsec":{"enabled":true,"lapiUrl":"https://lapi.example/","apiKey":"hunter2"}}`
	with := func(old, new string) string { return strings.Replace(on, old, new, 1) }
	for name, tc := range map[string]struct {
		current, doc string
		want         bool
	}{
		"the same":              {on, on, true},
		"another log level":     {on, with(`"enabled":true,`, `"enabled":true,"logLevel":"debug",`), true},
		"another group":         {on, with(`{`, `{"feeds/ipv4":{`+typedFeed("192.0.2.1")+`,"groups":[`+ipGroupWith("A", "Deny_Both", "deny")+`]},`), true},
		"another URL":           {on, with("lapi.example", "other.example"), false},
		"another key":           {on, with("hunter2", "hunter3"), false},
		"SPOA on":               {on, with(`"enabled":true,`, `"enabled":true,"spoa":true,`), false},
		"no settings before it": {`{}`, on, false},
		"off now":               {on, with(`"crowdsec":{"enabled":true`, `"crowdsec":{"enabled":false`), false},
		"off in both":           {`{}`, `{}`, false},
		"pfBlockerNG off now":   {on, with(`"maintenance":{"enabled":true`, `"maintenance":{"enabled":false`), false},
	} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := checkAgainst(t, tc.current, tc.doc)
			if got := report(t, stdout).CrowdSec; code != 0 || got == nil || *got != tc.want {
				t.Errorf("exit %d, stdout %q, stderr %q; want 0 and %t", code, stdout, stderr, tc.want)
			}
			if strings.Contains(stdout+stderr, "hunter") {
				t.Errorf("the key is in the output: %q %q", stdout, stderr)
			}
			if code, stdout, _ = runCheckSettings(t, []string{"--check-settings"}, tc.doc); code != 0 || report(t, stdout).CrowdSec != nil {
				t.Errorf("without settings in force: exit %d, stdout %q; want 0 and no answer", code, stdout)
			}
		})
	}
	code, stdout, _ := checkAgainst(t, on, with(`{`, `{"dns":{"decisionCacheMax":1.5},`))
	if code != 1 || report(t, stdout).CrowdSec != nil {
		t.Errorf("a refused document: exit %d, stdout %q; want 1 and no answer", code, stdout)
	}
}

// #6821: another value of a feed's credential makes its set a changed one, and neither value is in the output.
func TestCheckSettingsPrintsNoCredentialOfAChangedSet(t *testing.T) {
	doc := func(value string) string {
		return `{"credentials":{"sets":[{"id":"acme","values":[{"name":"key","value":"` + value + `"}]}]},"feeds/ipv4":{"feeds":[` +
			feedJSON("F", `"url":"https://example.org/{key}","credential":"acme"`) + `],"groups":[{"name":"A","action":"Deny_Both","listClass":"deny","entries":[` +
			entryJSON("F") + `]}]}}`
	}
	for value, unchanged := range map[string]string{"hunter2": "true", "hunter3": "false"} {
		code, stdout, stderr := checkAgainst(t, doc("hunter2"), doc(value))
		if code != 0 || !strings.Contains(stdout, `"unchanged":`+unchanged) || strings.Contains(stdout+stderr, "hunter") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want 0, %s and no credential", value, code, stdout, stderr, unchanged)
		}
	}
}
