package settings

import (
	"errors"
	"strings"
	"testing"
)

// A client's change to policy/dnsbl is held to the same rules as what the adapter reads (issue #4031): an edit is stored and read
// back, a hostile value is refused naming its field and leaves the stored values as they were.
func TestSavingPolicyDnsblStoresAnEditAndReadsItBack(t *testing.T) {
	st, _ := initialized(t)

	res, err := st.Save(t.Context(), changes(t, `{"policy/dnsbl": {"enabled": true, "top1mCount": 500, "safeSearchYoutube": "Strict",
		"tldExclusions": [{"domain": "example.com"}, {"domain": ".example.org"}],
		"tldAllowGtld": [{"tld": "arpa"}, {"tld": "com"}], "dnsblIpAction": "Deny_Both"}}`))
	if err != nil {
		t.Fatalf("Save: %v", err)
	}

	if len(res.Projections) != 1 || res.Projections[0].ResourceID != "settings/policy/dnsbl" {
		t.Fatalf("Save changed %s, want only settings/policy/dnsbl", jsonOf(t, res.Projections))
	}
	got := projection(t, get(t, st, "policy/dnsbl"), "policy/dnsbl").Value
	if got["enabled"] != true || got["top1mCount"] != int64(500) || got["safeSearchYoutube"] != "Strict" || got["dnsblIpAction"] != "Deny_Both" ||
		jsonOf(t, got["tldExclusions"]) != `[{"domain":"example.com"},{"domain":".example.org"}]` ||
		jsonOf(t, got["tldAllowGtld"]) != `[{"tld":"arpa"},{"tld":"com"}]` {
		t.Errorf("policy/dnsbl after Save = %s, want the edit over the defaults", jsonOf(t, got))
	}
}

func TestSavingPolicyDnsblRefusesAHostileValueNamingItsFieldAndKeepsTheStoredValues(t *testing.T) {
	for name, tc := range map[string]struct{ change, field string }{
		"a TLD exclusion with a line break": {`{"policy/dnsbl": {"tldExclusions": [{"domain": "a.example\nb.example"}]}}`, "policy/dnsbl.tldExclusions[0].domain"},
		"a count of zero":                   {`{"policy/dnsbl": {"top1mCount": 0}}`, "policy/dnsbl.top1mCount"},
		"a TLD with a comma":                {`{"policy/dnsbl": {"tldAllowCctld": [{"tld": "a,b"}]}}`, "policy/dnsbl.tldAllowCctld[0].tld"},
		"a mechanism off its tokens":        {`{"policy/dnsbl": {"logging": "default"}}`, "policy/dnsbl.logging"},
		"a repeated group":                  {`{"policy/dnsbl": {"groups": [{"name": "g"}, {"name": "g"}]}}`, "policy/dnsbl.groups[1].name"},
	} {
		t.Run(name, func(t *testing.T) {
			st, _ := initialized(t)
			before := get(t, st)

			_, err := st.Save(t.Context(), changes(t, tc.change))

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

// Scenario (#5179): a regular expression is its pattern; the text after # describes it. A change of the description of a stored pattern
// that is not served, or that is over the length limit, adds no pattern, and stands in no save's way. A row without a pattern is refused
// as a row without its key.
func TestADescriptionEditOfAStoredRegexIsTaken(t *testing.T) {
	long := strings.Repeat("a", 201)
	policy := func(line string) string {
		return `"policy/clients": {"userGroups": [{"id": "g", "name": "G", "networks": [{"network": "192.0.2.0/24"}]}],
			"policies": [{"id": "p", "name": "P", "userGroups": [{"group": "g"}], "regex": "on", "denyRegex": [{"pattern": "` + line + `"}]}]}`
	}
	for _, c := range []struct{ why, stored, change, field, code string }{
		{"an unserved pattern of a policy", policy("a(b # old"), policy("a(b # new"), "", ""},
		{"a long pattern of a policy", `"dns": {"regexCap": true}, ` + policy(long+" # old"), policy(long + " # new"), "", ""},
		{"another pattern", policy("a(b # old"), policy("a(c # old"), "policy/clients.policies[0].denyRegex[0].pattern", "invalid_regex"},
		{"a row without a pattern", policy("^ads"), strings.Replace(policy("^ads"), `"^ads"}`, `"^ads"}, {}`, 1), "policy/clients.policies[0].denyRegex[1].pattern", "required"},
	} {
		st, _ := initialized(t)
		errs, _, values := Check(Production(), changes(t, "{"+c.stored+"}"), nil)
		if errs != nil {
			t.Fatalf("%s: a load refuses the stored settings: %v", c.why, errs)
		}
		stores(t, st, values)
		dry := st.Validate(changes(t, "{"+c.change+"}"))
		_, saved := st.Save(t.Context(), changes(t, "{"+c.change+"}"))
		for how, err := range map[string]error{"dry run": dry, "save": saved} {
			var invalid *ValidationError
			if c.field == "" && err != nil || c.field != "" && (!errors.As(err, &invalid) || len(invalid.Fields) != 1 ||
				invalid.Fields[0].Field != c.field || invalid.Fields[0].Code != c.code) {
				t.Errorf("%s: the %s answers %v, want %q at %q", c.why, how, err, c.code, c.field)
			}
		}
	}
}
