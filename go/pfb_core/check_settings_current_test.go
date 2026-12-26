package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// checkAgainst runs --check-settings on candidate with current as the settings in force.
func checkAgainst(t *testing.T, current, candidate string) (int, string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "current.json")
	if err := os.WriteFile(path, []byte(current), 0o600); err != nil {
		t.Fatal(err)
	}
	return runCheckSettings(t, []string{"--check-settings", "--current-settings", path}, candidate)
}

// projectionsOf is document, {projection: {field: value}}, as a change set.
func projectionsOf(t *testing.T, document string) map[string]map[string]json.RawMessage {
	t.Helper()
	var p map[string]map[string]json.RawMessage
	if err := json.Unmarshal([]byte(document), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// saveOver is what Store.Save over current says of change: the fields it refuses, alone and with their messages (nil: it takes it).
func saveOver(t *testing.T, current, change string) (fields, saved []string) {
	t.Helper()
	dir := t.TempDir()
	values := map[string]any{}
	for id, v := range projectionsOf(t, current) {
		values[id] = v
	}
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(settingsDocument(t, 1, values)), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := settings.Open(dir, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Save(t.Context(), projectionsOf(t, change))
	if err != nil {
		refused, ok := err.(*settings.ValidationError)
		if !ok {
			t.Fatalf("Save = %v, want a verdict on the change", err)
		}
		for _, f := range refused.Fields {
			fields, saved = append(fields, f.Field), append(saved, f.Field+": "+f.Message)
		}
	}
	return fields, saved
}

// #4752: with the settings in force, the check gives the verdict SaveSettings gives for the same change over them: an item
// the candidate adds is held to the rules for an added item, one that was there is not. Without them the check stays a load's.
func TestCheckSettingsWithTheCurrentSettingsSaysWhatASaveWouldSay(t *testing.T) {
	const (
		oldDomain = `{"domain":"*.old.example"}` // a load takes it, a save does not add it
		oldGroup  = `{"name":"DNSBLIP"}`
	)
	domains := func(items string) string { return `{"dns":{"noAaaaList":[` + items + `]}}` }
	groups := func(items string) string { return `{"feeds/ipv4":{"groups":[` + items + `]}}` }
	dnsblGroups := func(items string) string { return `{"policy/dnsbl":{"groups":[` + items + `]}}` }
	geoipFeed := func(state string) string {
		return `{"name":"g","entries":[{"header":"NL","format":"geoip","url":"NL","state":"` + state + `"}]}`
	}
	for _, tc := range []struct {
		name, current, candidate string
		want                     []string // the fields at fault
		loads                    bool     // whether the check without the current settings passes it
	}{
		{"a good domain added", domains(``), domains(`{"domain":"a.example"}`), nil, true},
		{"a bad domain added", domains(``), domains(`{"domain":"*.a.example"}`), []string{"dns.noAaaaList[0].domain"}, true},
		{"a bad domain added to settings that hold none", `{}`, domains(`{"domain":"*.a.example"}`), []string{"dns.noAaaaList[0].domain"}, true},
		{"a bad domain that was there", domains(oldDomain), domains(oldDomain), nil, true},
		{"a bad domain added beside one that was there", domains(oldDomain), domains(oldDomain + `,{"domain":"*.a.example"}`),
			[]string{"dns.noAaaaList[1].domain"}, true},
		{"a good group added", groups(``), groups(`{"name":"mine"}`), nil, true},
		{"a reserved group added", groups(``), groups(`{"name":"Top"}`), []string{"feeds/ipv4.groups[0].name"}, true},
		{"a reserved group that was there, edited", groups(oldGroup), groups(`{"name":"DNSBLIP","action":"Deny_Both"}`), nil, true},
		{"a reserved group added beside one that was there", groups(oldGroup), groups(oldGroup + `,{"name":"Top"}`),
			[]string{"feeds/ipv4.groups[1].name"}, true},
		{"a group added under a name a load would clean", groups(``), groups(`{"name":"a b"}`), []string{"feeds/ipv4.groups[0].name"}, true},
		{"a group added with a header a load would clean", groups(``),
			groups(`{"name":"mine","entries":[{"header":"a b","url":"https://example.com/l"}]}`), []string{"feeds/ipv4.groups[0].entries[0].header"}, true},
		{"a group added under a name a load would leave out", groups(``), groups(`{"name":"!!!"}`), []string{"feeds/ipv4.groups[0].name"}, true},
		{"an integer changed to one below its range", `{"dns":{"decisionCacheMax":20000}}`, `{"dns":{"decisionCacheMax":500}}`,
			[]string{"dns.decisionCacheMax"}, true},
		{"an integer changed to one above its range", `{"dns":{"decisionCacheMax":20000}}`, `{"dns":{"decisionCacheMax":6000000}}`,
			[]string{"dns.decisionCacheMax"}, true},
		{"an integer out of its range changed to another", `{"dns":{"decisionCacheMax":500}}`, `{"dns":{"decisionCacheMax":501}}`,
			[]string{"dns.decisionCacheMax"}, true},
		{"0 over the default, given as null", `{"dns":{"decisionCacheMax":null}}`, `{"dns":{"decisionCacheMax":0}}`,
			[]string{"dns.decisionCacheMax"}, true},
		{"a group added with a legacy token", dnsblGroups(``), dnsblGroups(`{"name":"g","logging":"enabled"}`),
			[]string{"policy/dnsbl.groups[0].logging"}, true},
		{"a group changed to a legacy token", dnsblGroups(`{"name":"g","logging":"nxdomain"}`), dnsblGroups(`{"name":"g","logging":"enabled"}`),
			[]string{"policy/dnsbl.groups[0].logging"}, true},
		{"a group changed to a legacy token another one holds", dnsblGroups(`{"name":"g","logging":"nxdomain"},{"name":"h","logging":"enabled"}`),
			dnsblGroups(`{"name":"g","logging":"enabled"},{"name":"h"}`), []string{"policy/dnsbl.groups[0].logging"}, true},
		{"a GeoIP feed put on hold", groups(geoipFeed("enabled")), groups(geoipFeed("hold")), []string{"feeds/ipv4.groups[0].entries[0].state"}, true},
		{"the retired MaxMind CSV switch", `{"extras":{"maxmindCsvDisabled":true}}`, `{"extras":{"maxmindLocale":"de"}}`, nil, true},
		{"a value no load takes", domains(``), `{"dns":{"decisionCacheMax":1.5}}`, []string{"dns.decisionCacheMax"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if code, stdout, stderr := runCheckSettings(t, []string{"--check-settings"}, tc.candidate); (code == 0) != tc.loads {
				t.Errorf("without the current settings: exit %d, stdout %q, stderr %q; want it loaded: %t", code, stdout, stderr, tc.loads)
			}

			code, stdout, stderr := checkAgainst(t, tc.current, tc.candidate)
			if code > 1 {
				t.Fatalf("exit %d, stdout %q, stderr %q; want a verdict", code, stdout, stderr)
			}
			var checked []string
			for _, f := range report(t, stdout).FieldErrors {
				checked = append(checked, f.Field+": "+f.Message)
			}

			fields, saved := saveOver(t, tc.current, tc.candidate)
			if !slices.Equal(fields, tc.want) {
				t.Errorf("a save refuses %q, want %q", fields, tc.want)
			}
			if !slices.Equal(checked, saved) || (code == 0) != (saved == nil) {
				t.Errorf("exit %d with %q, want what a save says: %q", code, checked, saved)
			}
		})
	}
}

// #4752: a value a load cleans or converts stays allowed only where the settings in force hold it. change is what a client of
// SaveSettings sends for the same edit: the values as Core holds them, cleaned and converted.
func TestCheckSettingsTakesAStoredValueOnlyWhereItWas(t *testing.T) {
	const feed = `"entries":[{"header":"c d","url":"https://example.com/l"}]` // a load cleans c d to cd
	for _, tc := range []struct{ name, current, candidate, change string }{
		{"an integer out of its range that was there", `{"dns":{"decisionCacheMax":500}}`, `{"dns":{"decisionCacheMax":500,"control":true}}`,
			`{"dns":{"control":true}}`},
		{"a legacy token that was there", `{"policy/dnsbl":{"logging":"enabled","groups":[{"name":"g","logging":"enabled"}]}}`,
			`{"policy/dnsbl":{"logging":"enabled","groups":[{"name":"h"},{"name":"g","logging":"enabled","primary":true}]}}`,
			`{"policy/dnsbl":{"logging":"disabled_log","groups":[{"name":"h"},{"name":"g","logging":"disabled_log","primary":true}]}}`},
		{"a legacy token moved to another group", `{"policy/dnsbl":{"groups":[{"name":"g","logging":"enabled"},{"name":"h"}]}}`,
			`{"policy/dnsbl":{"groups":[{"name":"g"},{"name":"h","logging":"enabled"}]}}`,
			`{"policy/dnsbl":{"groups":[{"name":"g"},{"name":"h","logging":"enabled"}]}}`},
		{"a GeoIP feed that was on hold", `{"feeds/ipv4":{"groups":[{"name":"g","entries":[{"header":"NL","format":"geoip","url":"NL","state":"hold"}]}]}}`,
			`{"feeds/ipv4":{"groups":[{"name":"g","action":"Deny_Both","entries":[{"header":"NL","format":"geoip","url":"NL","state":"hold"}]}]}}`,
			`{"feeds/ipv4":{"groups":[{"name":"g","action":"Deny_Both","entries":[{"header":"NL","format":"geoip","url":"NL","state":"enabled"}]}]}}`},
		{"an added group with the header of another", `{"feeds/ipv4":{"groups":[{"name":"g",` + feed + `}]}}`,
			`{"feeds/ipv4":{"groups":[{"name":"g",` + feed + `},{"name":"n",` + feed + `}]}}`,
			`{"feeds/ipv4":{"groups":[{"name":"g","entries":[{"header":"cd","url":"https://example.com/l"}]},{"name":"n",` + feed + `}]}}`},
		{"a second group under a stored name", `{"feeds/ipv4":{"groups":[{"name":"a b"}]}}`, `{"feeds/ipv4":{"groups":[{"name":"a b"},{"name":"a b"}]}}`,
			`{"feeds/ipv4":{"groups":[{"name":"ab"},{"name":"a b"}]}}`},
		{"a group the load left out, now alone", `{"feeds/ipv4":{"groups":[{"name":"ab"},{"name":"a b",` + feed + `}]}}`,
			`{"feeds/ipv4":{"groups":[{"name":"a b",` + feed + `}]}}`,
			`{"feeds/ipv4":{"groups":[{"name":"ab","entries":[{"header":"cd","url":"https://example.com/l"}]}]}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := checkAgainst(t, tc.current, tc.candidate)
			if code > 1 {
				t.Fatalf("exit %d, stdout %q, stderr %q; want a verdict", code, stdout, stderr)
			}
			var checked []string
			for _, f := range report(t, stdout).FieldErrors {
				checked = append(checked, f.Field+": "+f.Message)
			}
			if _, saved := saveOver(t, tc.current, tc.change); !slices.Equal(checked, saved) || (code == 0) != (saved == nil) {
				t.Errorf("exit %d with %q, want what a save says: %q", code, checked, saved)
			}
		})
	}
}

// #4752: a name the settings in force hold uncleaned, as a platform that owns them may keep it, is not an added one: the check
// passes the document and reports what the load leaves out of it, as without the current settings.
func TestCheckSettingsWithTheCurrentSettingsTakesTheNamesThatWereThere(t *testing.T) {
	held := `{"feeds/ipv4":{"groups":[{"name":"a b"},{"name":"!!!"},{"name":"DNSBL IP","entries":[{"header":"c d","url":"https://example.com/l"}]}]}}`
	_, want, _ := runCheckSettings(t, []string{"--check-settings"}, held)
	if len(report(t, want).Faults) != 1 {
		t.Fatalf("the report without the current settings = %s, want the one fault of !!!", want)
	}
	code, stdout, stderr := checkAgainst(t, held, held)
	if code != 0 || stdout != want {
		t.Errorf("exit %d, stdout %q, stderr %q; want 0 and %q", code, stdout, stderr, want)
	}
	// the platform may store the clean name instead
	if code, stdout, stderr := checkAgainst(t, held, `{"feeds/ipv4":{"groups":[{"name":"ab"},{"name":"DNSBLIP"}]}}`); code != 0 {
		t.Errorf("the names cleaned: exit %d, stdout %q, stderr %q; want 0", code, stdout, stderr)
	}
}

// #4752: a field the candidate leaves out is its default, as at a load, never the value in force.
func TestCheckSettingsDoesNotFillTheCandidateFromTheCurrentSettings(t *testing.T) {
	current := `{"feeds/ipv4":{"groups":[{"name":"g","entries":[{"header":"h","url":"https://example.com/l"}]}]}}`
	code, stdout, stderr := checkAgainst(t, current, `{"feeds/ipv4":{"groups":[{"name":"g","entries":[{"header":"h"}]}]}}`)
	if code != 1 || !strings.Contains(stdout, `"feeds/ipv4.groups[0].entries[0].url"`) {
		t.Errorf("exit %d, stdout %q, stderr %q; want 1: the feed has no url", code, stdout, stderr)
	}
}

// #4752: without settings in force to compare with there is no verdict: exit 2, nothing on stdout, and the reason, which holds
// no secret.
func TestCheckSettingsRefusesCurrentSettingsItCannotUse(t *testing.T) {
	const secret = `{"feeds/ipv4":{"groups":[{"name":"g","entries":[{"header":"h","url":"https://example.com/l","credentials":"user:s3cret/"}]}]}}`
	for _, current := range []string{``, `null`, `[]`, `{} {}`, secret, strings.TrimSuffix(secret, "}"), `{"nosuch":{}}`} {
		code, stdout, stderr := checkAgainst(t, current, `{}`)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "the current settings") || strings.Contains(stderr, "s3cret") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q; want 2 and the reason without the secret", current, code, stdout, stderr)
		}
	}
	missing := filepath.Join(t.TempDir(), "missing.json")
	for name, args := range map[string][]string{
		"a missing file":            {"--check-settings", "--current-settings", missing},
		"a relative path":           {"--check-settings", "--current-settings", "current.json"},
		"without --check-settings":  coreArgs(scratchDir(t), "run", "--current-settings", missing),
		"beside another mode's":     {"--check-settings", "--current-settings", missing, "--state-dir", t.TempDir()},
		"beside the settings' file": {"--check-settings", "--settings-file", missing},
	} {
		code, stdout, stderr := runCheckSettings(t, args, `{}`)
		if code != 2 || stdout != "" || strings.Contains(stderr, "not defined") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want 2 and the reason", name, code, stdout, stderr)
		}
	}
}

// #1621: the pfSense pages check a change to the Users, User Groups and Group Policies this way before they store it. The check says
// what a save says: a policy may not take up a DNSBL group that is not on, nor a regex the decider does not serve. What the
// settings in force already held stays.
func TestCheckSettingsHoldsAGroupPolicyToASavesRules(t *testing.T) {
	doc := func(groups, pattern string) string {
		return `{"feeds/dnsbl":{"groups":[{"name":"Ads","action":"unbound"},{"name":"Off","action":"Disabled"}]},
			"policy/clients":{"userGroups":[{"id":"g","name":"G","networks":[{"network":"192.0.2.0/24"}]}],
			"policies":[{"id":"p","name":"Kids","userGroups":[{"group":"g"}],"dnsblGroups":[` + groups + `],"denyRegex":[{"pattern":"` + pattern + `"}]}]}}`
	}
	const ads, off = `{"group":"Ads"}`, `{"group":"Ads"},{"group":"Off"}`
	for why, tc := range map[string]struct{ current, candidate, field string }{
		"a group that is on":                {`{}`, doc(ads, "a"), ""},
		"a group that is off":               {doc(ads, "a"), doc(off, "a"), "policy/clients.policies[0].dnsblGroups[1].group"},
		"a group that is off, in force":     {doc(off, "a"), doc(off, "a"), ""},
		"a regex that does not compile":     {doc(ads, "a"), doc(ads, "a("), "policy/clients.policies[0].denyRegex[0].pattern"},
		"one in a policy that is new":       {`{}`, doc(ads, "a("), "policy/clients.policies[0].denyRegex[0].pattern"},
		"one that does not compile, stored": {doc(ads, "a("), doc(ads, "a("), ""},
	} {
		code, stdout, stderr := checkAgainst(t, tc.current, tc.candidate)
		if r := report(t, stdout); tc.field == "" && (code != 0 || len(r.FieldErrors) != 0) ||
			tc.field != "" && (code != 1 || len(r.FieldErrors) != 1 || r.FieldErrors[0].Field != tc.field) {
			t.Errorf("%s: exit %d, field errors %v, stderr %q; want %q refused", why, code, r.FieldErrors, stderr, tc.field)
		}
	}
}

// Scenario (#5179): the check leaves a name out that a load cannot clean, and the field errors of the rows after it still name the place
// each has in the document that was given, whether the row itself, a list in it or the whole list is at fault.
func TestAFieldErrorNamesTheRowOfTheDocumentBesideOnesLeftOut(t *testing.T) {
	const gone, good = `{"name":"!!!"}`, `{"name":"a","entries":[{"header":"h","url":"https://a.example/l"}]}`
	groups := func(rows ...string) string { return `{"feeds/ipv4":{"groups":[` + strings.Join(rows, ",") + `]}}` }
	for _, tc := range []struct {
		name, doc string
		want      []string
	}{
		{"none left out", groups(good, `{"name":"b","bindAddress":"x"}`), []string{"groups[1].bindAddress"}},
		{"one before", groups(gone, good, `{"name":"b","bindAddress":"x"}`), []string{"groups[2].bindAddress"}},
		{"one after", groups(`{"name":"b","bindAddress":"x"}`, gone), []string{"groups[0].bindAddress"}},
		{"several, around several", groups(gone, `{"name":"b","bindAddress":"x"}`, `{"name":"???"}`, `{"name":"-"}`, good, `{"name":"c","bindAddress":"x"}`),
			[]string{"groups[1].bindAddress", "groups[5].bindAddress"}},
		{"in a list of a row after one", groups(gone, `{"name":"b","entries":[{"header":"!!!"},{"header":"i","state":"disabled"},{"header":"j"}]}`),
			[]string{"groups[1].entries[2].url"}},
		{"in the list of another row", groups(`{"name":"b","entries":[{"header":"!!!"}]}`, `{"name":"c","entries":[{"header":"j"}]}`), []string{"groups[1].entries[0].url"}},
		{"a whole list's rule", groups(good, gone, `{"name":"b","entries":[{"header":"!!!"},{"header":"h","url":"https://b.example/l"}]}`),
			[]string{"groups[2].entries[1].header"}},
	} {
		for how, args := range map[string]func() (int, string, string){
			"as a load":               func() (int, string, string) { return runCheckSettings(t, []string{"--check-settings"}, tc.doc) },
			"over the names in force": func() (int, string, string) { return checkAgainst(t, heldNames, tc.doc) },
		} {
			code, stdout, stderr := args()
			if code != 1 {
				t.Fatalf("%s, %s: exit %d, stdout %q, stderr %q; want 1", tc.name, how, code, stdout, stderr)
			}
			var got []string
			for _, f := range report(t, stdout).FieldErrors {
				got = append(got, strings.TrimPrefix(f.Field, "feeds/ipv4."))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("%s, %s: the fields at fault are %q, want %q", tc.name, how, got, tc.want)
			}
		}
	}
}

// So does the error of a rule that a change is held to across its groups (#5179).
func TestTheErrorOfAChangeNamesTheRowOfTheDocumentBesideOnesLeftOut(t *testing.T) {
	code, stdout, stderr := checkAgainst(t, heldNames,
		`{"feeds/ipv4":{"groups":[{"name":"!!!"},{"name":"a","customList":"192.0.2.1","entries":[{"header":"a_custom","url":"https://a.example/l"}]}]}}`)
	if code != 1 {
		t.Fatalf("exit %d, stdout %q, stderr %q; want 1", code, stdout, stderr)
	}
	if errs := report(t, stdout).FieldErrors; len(errs) != 1 || errs[0].Field != "feeds/ipv4.groups[1].entries[0].header" {
		t.Errorf("field errors %v, want one, at feeds/ipv4.groups[1].entries[0].header", errs)
	}
}

// heldNames are settings in force that hold each name TestAFieldErrorNamesTheRowOfTheDocumentBesideOnesLeftOut has left out, in the same group.
const heldNames = `{"feeds/ipv4":{"groups":[{"name":"!!!"},{"name":"???"},{"name":"-"},{"name":"b","entries":[{"header":"!!!","state":"disabled"}]}]}}`

// Scenario (#5179): the faults a change makes across projections come in the order of the projections, as every other field error does.
func TestTheFaultsOfAChangeComeInTheOrderOfTheProjections(t *testing.T) {
	code, stdout, stderr := checkAgainst(t, `{}`, `{"dns":{"regexCap":true},"policy/dnsbl":{"regexList":[{"pattern":"`+strings.Repeat("a", 201)+
		`"}]},"policy/clients":{"policyOnlyGroups":[{"group":"Gone"}]},"feeds/dnsbl":{"groups":[{"name":"A","customList":"a.example","entries":[{"header":"A_custom","url":"https://a.example/l"}]}]}}`)
	if code != 1 {
		t.Fatalf("exit %d, stdout %q, stderr %q; want 1", code, stdout, stderr)
	}
	var got []string
	for _, f := range report(t, stdout).FieldErrors {
		got = append(got, f.Field)
	}
	if want := []string{"feeds/dnsbl.groups[0].entries[0].header", "policy/dnsbl.regexList[0].pattern", "policy/clients.policyOnlyGroups[0].group"}; !slices.Equal(got, want) {
		t.Errorf("field errors %q, want %q", got, want)
	}
}
