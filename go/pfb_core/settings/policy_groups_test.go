package settings

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// A Group Policy names DNSBL groups of feeds/dnsbl by name, those with Blacklist categories too (issue #1621): each must be there and on. A save that
// takes one away is refused whichever projection it changes, and one that renames it in both passes. One already gone (edited
// outside pfBlockerNG) stands in no other save's way.
func TestAGroupPolicysDNSBLGroupsStayThere(t *testing.T) {
	const (
		policy = `"policy/clients": {"userGroups": [{"id": "g", "name": "G", "networks": [{"network": "192.0.2.0/24"}]}],
			"policies": [{"id": "p", "name": "Kids", "userGroups": [{"group": "g"}], "dnsblGroups": [{"group": "Ads"}, {"group": "UT1"}]}]}`
		feeds   = `"feeds/dnsbl": {"groups": [{"name": "Ads", "action": "unbound"}, {"name": "Off", "action": "Disabled"}]}`
		withUT1 = `"feeds/dnsbl": {"groups": [{"name": "Ads", "action": "unbound"}, {"name": "Off", "action": "Disabled"},
			{"name": "UT1", "action": "unbound", "entries": [{"kind": "category", "ref": "ut1/adult"}]}]}`
		field = "policy/clients.policies[0].dnsblGroups"
	)
	st, _ := initialized(t)
	refused := func(why, change, at string) {
		t.Helper()
		_, err := st.Save(t.Context(), changes(t, "{"+change+"}"))
		verr := st.Validate(changes(t, "{"+change+"}"))
		for how, err := range map[string]error{"save": err, "dry run": verr} {
			var invalid *ValidationError
			if !errors.As(err, &invalid) || len(invalid.Fields) != 1 || invalid.Fields[0].Field != at || !strings.Contains(invalid.Fields[0].Message, `"Kids"`) {
				t.Errorf("%s: the %s answers %v, want a refusal of %s that names the policy", why, how, err, at)
			}
		}
	}
	saved := func(why, change string) {
		t.Helper()
		if _, err := st.Save(t.Context(), changes(t, "{"+change+"}")); err != nil {
			t.Fatalf("%s: %v", why, err)
		}
	}
	saved("the groups alone", feeds)
	refused("the group of the categories is not there", policy, field+"[1].group")
	saved("the policy with the categories it names", policy+","+withUT1)
	refused("the group goes", `"feeds/dnsbl": {"groups": [{"name": "UT1"}]}`, field+"[0].group")
	refused("the group is switched off", `"feeds/dnsbl": {"groups": [{"name": "Ads", "action": "Disabled"}, {"name": "UT1"}]}`, field+"[0].group")
	refused("the categories are switched off", `"feeds/dnsbl": {"groups": [{"name": "Ads"}, {"name": "UT1", "action": "Disabled"}]}`, field+"[1].group")
	renamed := strings.ReplaceAll(policy+","+withUT1, `"Ads"`, `"Adverts"`)
	saved("a rename of both", renamed)

	// The platform dropped the group behind Core's back: another save passes, also one of the policy itself.
	st.values["feeds/dnsbl"]["groups"] = []any{}
	stores(t, st, st.values)
	saved("another projection", `"dns": {"replyLogging": false}`)
	saved("the policy as it was", `"policy/clients": {"policies": [{"id": "p", "name": "Kids", "enabled": true}]}`)
	refused("another missing group", `"policy/clients": {"policies": [{"id": "p", "dnsblGroups": [{"group": "Adverts"}, {"group": "None"}]}]}`, field+"[1].group")
}

// DNSBL groups for policies only are there and on when they are added (issue #1621): a name that means nothing now would keep a group
// made later out of Baseline. One that went since stays, as another save did not add it.
func TestADNSBLGroupForPoliciesOnlyIsThere(t *testing.T) {
	st, _ := initialized(t)
	feeds := `{"feeds/dnsbl": {"groups": [{"name": "Ads", "action": "unbound"}]}}`
	for _, c := range []struct{ change, field string }{
		{feeds, ""}, {`{"policy/clients": {"policyOnlyGroups": [{"group": "Ads"}]}}`, ""},
		{`{"policy/clients": {"policyOnlyGroups": [{"group": "Ads"}, {"group": "Future"}]}}`, "policy/clients.policyOnlyGroups[1].group"},
		{`{"feeds/dnsbl": {"groups": [{"name": "Ads", "action": "Disabled"}]}}`, ""}, // one that is off is there, and can be renamed
		{`{"feeds/dnsbl": {"groups": [{"name": "Adverts", "action": "Disabled"}]}, "policy/clients": {"policyOnlyGroups": [{"group": "Adverts"}]}}`, ""},
		{`{"feeds/dnsbl": {"groups": [{"name": "Ads", "action": "unbound"}]}, "policy/clients": {"policyOnlyGroups": [{"group": "Ads"}]}}`, ""},
		{`{"feeds/dnsbl": {"groups": []}}`, "policy/clients.policyOnlyGroups[0].group"}, // one made later by its name would not be in Baseline
		{`{"policy/clients": {"policyOnlyGroups": [{"group": "Ads"}, {"group": "UT1"}]}}`, "policy/clients.policyOnlyGroups[1].group"},
		{`{"feeds/dnsbl": {"groups": [{"name": "Ads"}, {"name": "UT1", "action": "unbound", "entries": [{"kind": "category", "ref": "ut1/adult"}]}]},
			"policy/clients": {"policyOnlyGroups": [{"group": "Ads"}, {"group": "UT1"}]}}`, ""},
		{`{"feeds/dnsbl": {"groups": [{"name": "UT1"}]}, "policy/clients": {"policyOnlyGroups": [{"group": "UT1"}]}}`, ""},
	} {
		_, err := st.Save(t.Context(), changes(t, c.change))
		var invalid *ValidationError
		if c.field == "" && err != nil || c.field != "" && (!errors.As(err, &invalid) || len(invalid.Fields) != 1 || invalid.Fields[0].Field != c.field) {
			t.Errorf("%s = %v, want a refusal of %q", c.change, err, c.field)
		}
	}
	st.values["feeds/dnsbl"]["groups"] = []any{} // gone behind Core's back: it stands in no save's way
	stores(t, st, st.values)
	if _, err := st.Save(t.Context(), changes(t, `{"dns": {"replyLogging": false}}`)); err != nil {
		t.Errorf("a save beside a name that was gone already = %v", err)
	}
}

// With the 200-character limit of the DNSBL regular expressions on, a policy cannot gain a longer one, which the Update would leave out (issue
// #1621). One it has already stays.
func TestAPolicysRegexIsHeldToTheLengthLimit(t *testing.T) {
	long, longer := strings.Repeat("a", 201), strings.Repeat("a", 202)
	policy := func(patterns string) string {
		return `"policy/clients": {"userGroups": [{"id": "g", "name": "G", "networks": [{"network": "192.0.2.0/24"}]}],
			"policies": [{"id": "p", "name": "P", "userGroups": [{"group": "g"}], "permitRegex": [` + patterns + `]}]}`
	}
	st, _ := initialized(t)
	for _, c := range []struct{ change, field string }{
		{policy(`{"pattern": "` + long + `"}`), ""},
		{`"dns": {"regexCap": true}`, ""},
		{policy(`{"pattern": "` + long + `"}, {"pattern": "` + longer + `"}`), "policy/clients.policies[0].permitRegex[1].pattern"},
		{policy(`{"pattern": "` + long + `"}, {"pattern": "short # ` + longer + `"}`), ""},
		{strings.Replace(policy(`{"pattern": "`+long+`"}`), `]}]}`, `], "denyRegex": [{"pattern": "x`+long+`"}]}]}`, 1), "policy/clients.policies[0].denyRegex[0].pattern"},
		{strings.Replace(policy(`{"pattern": "`+long+`"}`), `"policies": [`, `"policies": [{"id": "q", "name": "Q", "userGroups": [{"group": "g"}], "permitRegex": [{"pattern": "`+long+`"}]}, `, 1),
			"policy/clients.policies[0].permitRegex[0].pattern"}, // what another policy holds is no leave for this one
	} {
		_, err := st.Save(t.Context(), changes(t, "{"+c.change+"}"))
		var invalid *ValidationError
		if c.field == "" && err != nil || c.field != "" && (!errors.As(err, &invalid) || len(invalid.Fields) != 1 || invalid.Fields[0].Field != c.field) {
			t.Errorf("%.120s = %v, want a refusal of %q", c.change, err, c.field)
		}
	}
}

// What a policy permits and denies at once is refused, a regular expression by its pattern alone; and a denied domain is one the
// decider can match (issue #1621).
func TestAPolicysRulesAreHeldToWhatTheyMean(t *testing.T) {
	rules := func(list, key string, values ...string) string {
		var items []string
		for _, v := range values {
			items = append(items, `{"`+key+`": "`+v+`"}`)
		}
		return `"` + list + `": [` + strings.Join(items, ", ") + `]`
	}
	for _, c := range []struct{ rules, field string }{
		{rules("permitRegex", "pattern", "foo") + "," + rules("denyRegex", "pattern", "foo # why"), "denyRegex[0].pattern"},
		{rules("permitRegex", "pattern", "foo") + "," + rules("denyRegex", "pattern", "foo."), ""},
		{rules("permit", "domain", "a.example") + "," + rules("deny", "domain", "a.example"), "deny[0].domain"},
		{rules("deny", "domain", "ads.example", ".xyz", "_dmarc.ads.example", "-ads.example", "ads-.example"), ""},
		{rules("deny", "domain", "ads.example", "-.example"), "deny[1].domain"},
		{rules("deny", "domain", "---.example"), "deny[0].domain"},
		{rules("permit", "domain", "ads.example", "-.example"), "permit[1].domain"},
		{rules("permit", "domain", ".xyz", "_dmarc.ads.example", "-ads.example"), ""},
		{rules("deny", "domain", "tracker.123"), "deny[0].domain"},
		{rules("deny", "domain", "192.0.2.1"), "deny[0].domain"},
	} {
		st, _ := initialized(t)
		_, err := st.Save(t.Context(), changes(t, `{"policy/clients": {"userGroups": [{"id": "g", "name": "G", "networks": [{"network": "192.0.2.0/24"}]}],
			"policies": [{"id": "p", "name": "P", "userGroups": [{"group": "g"}], `+c.rules+`}]}}`))
		var invalid *ValidationError
		if c.field == "" && err != nil || c.field != "" && (!errors.As(err, &invalid) || len(invalid.Fields) != 1 || invalid.Fields[0].Field != "policy/clients.policies[0]."+c.field) {
			t.Errorf("%s = %v, want a refusal of %q", c.rules, err, c.field)
		}
	}
}

// Scenario (#5179): the dry run says of a Group Policy's regular expression what the save says: one the decider does not serve is refused
// when a change adds it, and one that was stored before stands in no way.
func TestTheDryRunHoldsAPolicysRegexToWhatTheSaveDoes(t *testing.T) {
	policy := func(id, list, patterns string) string {
		return `{"id": "` + id + `", "name": "` + id + `", "userGroups": [{"group": "g"}], "deny": [{"domain": "ads.example"}], "` + list + `": [` + patterns + `]}`
	}
	change := func(policies ...string) string {
		return `{"policy/clients": {"userGroups": [{"id": "g", "name": "G", "networks": [{"network": "192.0.2.0/24"}]}], "policies": [` + strings.Join(policies, ", ") + `]}}`
	}
	const good, stored, bad = `{"pattern": "^ads"}`, `{"pattern": "a(b"}`, `{"pattern": "c(d"}`
	for _, c := range []struct{ why, change, field string }{
		{"a pattern that is served", change(policy("p", "denyRegex", good)), ""},
		{"a new pattern that is not", change(policy("p", "denyRegex", good+", "+bad)), "policies[0].denyRegex[1].pattern"},
		{"the stored one", change(policy("p", "denyRegex", stored+", "+good)), ""},
		{"a new one beside the stored one", change(policy("p", "denyRegex", stored+", "+bad)), "policies[0].denyRegex[1].pattern"},
		{"the stored one in the policy's other list", change(policy("p", `denyRegex": [], "permitRegex`, stored)), "policies[0].permitRegex[0].pattern"},
		{"the stored one in another policy", change(policy("p", "denyRegex", stored), policy("q", "denyRegex", stored)), "policies[1].denyRegex[0].pattern"},
		{"another projection", `{"dns": {"replyLogging": false}}`, ""},
	} {
		st, _ := initialized(t)
		if _, err := st.Save(t.Context(), changes(t, change(policy("p", "denyRegex", good)))); err != nil {
			t.Fatal(err)
		}
		st.values["policy/clients"]["policies"].([]any)[0].(map[string]any)["denyRegex"] = []any{map[string]any{"pattern": "a(b"}} // as an older version stored it
		stores(t, st, st.values)
		dry := st.Validate(changes(t, c.change))
		_, saved := st.Save(t.Context(), changes(t, c.change))
		for how, err := range map[string]error{"dry run": dry, "save": saved} {
			var invalid *ValidationError
			if c.field == "" && err != nil || c.field != "" && (!errors.As(err, &invalid) || len(invalid.Fields) != 1 ||
				invalid.Fields[0].Field != "policy/clients."+c.field || invalid.Fields[0].Code != "invalid_regex") {
				t.Errorf("%s: the %s answers %v, want a refusal of %q", c.why, how, err, c.field)
			}
		}
	}
}

// Scenario (#5179): a Group Policy's regular expression that is not served is named beside the policy's other faults, by the save and by
// the check over the settings in force alike.
func TestAPolicysRegexIsNamedBesideItsOtherFaults(t *testing.T) {
	const change = `{"policy/clients": {"userGroups": [{"id": "g", "name": "G", "networks": [{"network": "192.0.2.0/24"}]}],
		"policies": [{"id": "p", "name": "P", "userGroups": [{"group": "g"}], "schedule": "bad\u0001name", "regex": "on", "denyRegex": [{"pattern": "c(d"}]}]}}`
	want := []string{"policy/clients.policies[0].denyRegex[0].pattern invalid_regex", "policy/clients.policies[0].schedule pattern_mismatch"}
	st, _ := initialized(t)
	_, saved := st.Save(t.Context(), changes(t, change))
	checked, _, _ := Check(Production(), changes(t, change), changes(t, `{}`))
	for how, errs := range map[string][]FieldError{"the save": validationErr(t, "Save", saved), "the check": checked} {
		var got []string
		for _, e := range errs {
			got = append(got, e.Field+" "+e.Code)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s answers %q, want %q", how, got, want)
		}
	}
}
