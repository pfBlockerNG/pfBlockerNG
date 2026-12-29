package settings

import (
	"errors"
	"fmt"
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

// Scenario (#6162): an alias that Zero Trust never denies is enough for a policy to decide something.
func TestAPolicyWithOnlyAZeroTrustExemptionIsAccepted(t *testing.T) {
	st, _ := initialized(t)
	const policy = `{"policy/clients": {"userGroups": [{"id": "g", "name": "G", "networks": [{"network": "192.0.2.0/24"}]}],
		"policies": [{"id": "p", "name": "Kids", "userGroups": [{"group": "g"}], "ztaExempt": "%s"}]}}`
	_, err := st.Save(t.Context(), changes(t, fmt.Sprintf(policy, "")))
	if errs := validationErr(t, "Save", err); len(errs) != 1 || errs[0].Code != "policy_decides_nothing" {
		t.Errorf("a policy with nothing answers %v, want policy_decides_nothing", errs)
	}
	if _, err := st.Save(t.Context(), changes(t, fmt.Sprintf(policy, "Printers"))); err != nil {
		t.Errorf("a policy with only ztaExempt: %v", err)
	}
}
