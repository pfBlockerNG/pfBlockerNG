package settings

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// A client's change to policy/dnsbl is held to the same rules as what the adapter reads (issue #4031): an edit is stored and read
// back, a hostile value is refused naming its field and leaves the stored values as they were.
func TestSavingPolicyDnsblStoresAnEditAndReadsItBack(t *testing.T) {
	st, _ := initialized(t)
	before := get(t, st)

	res, err := st.Save(t.Context(), before.Revision, changes(t, `{"policy/dnsbl": {"enabled": true, "top1mCount": 500, "safeSearchYoutube": "Strict",
		"whitelist": [{"domain": "example.com"}, {"domain": ".example.org"}], "regexList": [{"pattern": "^Ads\\. # trailing"}],
		"tldAllowGtld": [{"tld": "arpa"}, {"tld": "com"}], "dnsblIpAction": "Deny_Both"}}`))
	if err != nil {
		t.Fatalf("Save: %v", err)
	}

	if len(res.Projections) != 1 || res.Projections[0].ResourceID != "settings/policy/dnsbl" {
		t.Fatalf("Save changed %s, want only settings/policy/dnsbl", jsonOf(t, res.Projections))
	}
	got := projection(t, get(t, st, "policy/dnsbl"), "policy/dnsbl").Value
	if got["enabled"] != true || got["top1mCount"] != int64(500) || got["safeSearchYoutube"] != "Strict" || got["regex"] != false || got["dnsblIpAction"] != "Deny_Both" ||
		jsonOf(t, got["whitelist"]) != `[{"domain":"example.com"},{"domain":".example.org"}]` || jsonOf(t, got["regexList"]) != `[{"pattern":"^Ads\\. # trailing"}]` ||
		jsonOf(t, got["tldAllowGtld"]) != `[{"tld":"arpa"},{"tld":"com"}]` {
		t.Errorf("policy/dnsbl after Save = %s, want the edit over the defaults", jsonOf(t, got))
	}
}

func TestSavingPolicyDnsblRefusesAHostileValueNamingItsFieldAndKeepsTheStoredValues(t *testing.T) {
	for name, tc := range map[string]struct{ change, field string }{
		"a whitelist entry with a line break":   {`{"policy/dnsbl": {"whitelist": [{"domain": "a.example\nb.example"}]}}`, "policy/dnsbl.whitelist[0].domain"},
		"a whitelist entry with no dot":         {`{"policy/dnsbl": {"whitelist": [{"domain": "nodots"}]}}`, "policy/dnsbl.whitelist[0].domain"},
		"a whitelist entry with an empty label": {`{"policy/dnsbl": {"whitelist": [{"domain": "a..example"}]}}`, "policy/dnsbl.whitelist[0].domain"},
		"a regex entry that is a comment":       {`{"policy/dnsbl": {"regexList": [{"pattern": "#a"}]}}`, "policy/dnsbl.regexList[0].pattern"},
		"a count of zero":                       {`{"policy/dnsbl": {"top1mCount": 0}}`, "policy/dnsbl.top1mCount"},
		"a TLD with a comma":                    {`{"policy/dnsbl": {"tldAllowCctld": [{"tld": "a,b"}]}}`, "policy/dnsbl.tldAllowCctld[0].tld"},
		"a mechanism off its tokens":            {`{"policy/dnsbl": {"logging": "default"}}`, "policy/dnsbl.logging"},
		"a repeated group":                      {`{"policy/dnsbl": {"groups": [{"name": "g"}, {"name": "g"}]}}`, "policy/dnsbl.groups[1].name"},
	} {
		t.Run(name, func(t *testing.T) {
			st, _ := initialized(t)
			before := get(t, st)

			_, err := st.Save(t.Context(), before.Revision, changes(t, tc.change))

			var invalid *ValidationError
			if !errors.As(err, &invalid) || len(invalid.Fields) == 0 || invalid.Fields[0].Field != tc.field {
				t.Fatalf("Save = %v, want a validation error naming %s", err, tc.field)
			}
			if after := get(t, st); jsonOf(t, after) != jsonOf(t, before) {
				t.Errorf("the refused Save changed the settings\nbefore %s\nafter  %s", jsonOf(t, before), jsonOf(t, after))
			}
		})
	}
}

// Scenario (#5179): the Regex List of Baseline is held to what a Group Policy's regular expressions are: a pattern a change adds is one the
// decider serves, whether the list is on or not, and within the length limit while that is on. One stored before stands in no way.
func TestARegexListGainsOnlyPatternsThatAreServed(t *testing.T) {
	long := strings.Repeat("a", 201)
	list := func(patterns ...string) string {
		for i, p := range patterns {
			patterns[i] = `{"pattern": "` + p + `"}`
		}
		return `"regexList": [` + strings.Join(patterns, ", ") + `]`
	}
	for _, c := range []struct{ why, change, field, code string }{
		{"a pattern that is served", `{"policy/dnsbl": {"regex": true, ` + list("^ads # why") + `}}`, "", ""},
		{"one that is not", `{"policy/dnsbl": {"regex": true, ` + list("^ads", "c(d") + `}}`, "regexList[1].pattern", "invalid_regex"},
		{"one that is not, in a list that is off", `{"policy/dnsbl": {` + list("c(d") + `}}`, "regexList[0].pattern", "invalid_regex"},
		{"the stored one", `{"policy/dnsbl": {` + list("a(b", "^ads") + `}}`, "", ""},
		{"a new one beside the stored one", `{"policy/dnsbl": {` + list("a(b", "c(d") + `}}`, "regexList[1].pattern", "invalid_regex"},
		{"another field", `{"policy/dnsbl": {"regex": true}}`, "", ""},
		{"another projection", `{"dns": {"replyLogging": false}}`, "", ""},
		{"a long one without the limit", `{"policy/dnsbl": {` + list(long) + `}}`, "", ""},
		{"a long one with the limit", `{"dns": {"regexCap": true}, "policy/dnsbl": {` + list(long) + `}}`, "regexList[0].pattern", "regex_too_long"},
		{"the limit alone", `{"dns": {"regexCap": true}}`, "", ""},
	} {
		st, _ := initialized(t)
		st.values["policy/dnsbl"]["regexList"] = []any{map[string]any{"pattern": "a(b"}} // as an older version stored it
		dry := st.Validate(changes(t, c.change))
		_, saved := st.Save(t.Context(), 1, changes(t, c.change))
		for how, err := range map[string]error{"dry run": dry, "save": saved} {
			var invalid *ValidationError
			if c.field == "" && err != nil || c.field != "" && (!errors.As(err, &invalid) || len(invalid.Fields) != 1 ||
				invalid.Fields[0].Field != "policy/dnsbl."+c.field || invalid.Fields[0].Code != c.code) {
				t.Errorf("%s: the %s answers %v, want %q at %q", c.why, how, err, c.code, c.field)
			}
		}
	}
}

// A stored list with such a pattern still loads (#5179).
func TestAStoredRegexListThatIsNotServedLoads(t *testing.T) {
	document := map[string]map[string]json.RawMessage{"policy/dnsbl": {"regexList": json.RawMessage(`[{"pattern": "a(b"}]`)}}
	if errs, faults, _ := Check(Production(), document, nil); errs != nil || faults != nil {
		t.Errorf("a load answers %v %v, want it taken", errs, faults)
	}
	if errs, _, _ := Check(Production(), document, document); errs != nil {
		t.Errorf("the same document over itself answers %v, want it taken", errs)
	}
	if errs, _, _ := Check(Production(), document, map[string]map[string]json.RawMessage{}); len(errs) != 1 || errs[0].Field != "policy/dnsbl.regexList[0].pattern" {
		t.Errorf("the same document over none answers %v, want the pattern refused", errs)
	}
}

// Scenario (#5179): a regular expression is its pattern; the text after # describes it. A change of the description of a stored pattern
// that is not served, or that is over the length limit, adds no pattern, and stands in no save's way. A row without a pattern is refused
// as a row without its key.
func TestADescriptionEditOfAStoredRegexIsTaken(t *testing.T) {
	long := strings.Repeat("a", 201)
	policy := func(line string) string {
		return `"policy/clients": {"userGroups": [{"id": "g", "name": "G", "networks": [{"network": "192.0.2.0/24"}]}],
			"policies": [{"id": "p", "name": "P", "userGroups": [{"group": "g"}], "regex": "on", "denyRegex": [{"pattern": "` + line + `"}]}]}`
	}
	baseline := func(line string) string { return `"policy/dnsbl": {"regexList": [{"pattern": "` + line + `"}]}` }
	for _, c := range []struct{ why, stored, change, field, code string }{
		{"an unserved pattern of the Regex List", baseline("a(b # old"), baseline("a(b # new"), "", ""},
		{"an unserved pattern of a policy", policy("a(b # old"), policy("a(b # new"), "", ""},
		{"a long pattern of the Regex List", `"dns": {"regexCap": true}, ` + baseline(long+" # old"), baseline(long + " # new"), "", ""},
		{"a long pattern of a policy", `"dns": {"regexCap": true}, ` + policy(long+" # old"), policy(long + " # new"), "", ""},
		{"another pattern", baseline("a(b # old"), baseline("a(c # old"), "policy/dnsbl.regexList[0].pattern", "invalid_regex"},
		{"a row without a pattern", baseline("^ads"), `"policy/dnsbl": {"regexList": [{"pattern": "^ads"}, {}]}`, "policy/dnsbl.regexList[1].pattern", "required"},
	} {
		st, _ := initialized(t)
		errs, _, values := Check(Production(), changes(t, "{"+c.stored+"}"), nil)
		if errs != nil {
			t.Fatalf("%s: a load refuses the stored settings: %v", c.why, errs)
		}
		st.values = values
		dry := st.Validate(changes(t, "{"+c.change+"}"))
		_, saved := st.Save(t.Context(), 1, changes(t, "{"+c.change+"}"))
		for how, err := range map[string]error{"dry run": dry, "save": saved} {
			var invalid *ValidationError
			if c.field == "" && err != nil || c.field != "" && (!errors.As(err, &invalid) || len(invalid.Fields) != 1 ||
				invalid.Fields[0].Field != c.field || invalid.Fields[0].Code != c.code) {
				t.Errorf("%s: the %s answers %v, want %q at %q", c.why, how, err, c.code, c.field)
			}
		}
	}
}
