package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Scenario (#6162): a store that holds the rules once typed in a Group Policy.
// Given one policy with typed rules beside a DNSBL group, and one with nothing but typed rules.
// Then the store loads without them and keeps the rest, another save passes and stores none of them, and a change that takes away the last
// thing a policy decides is still refused.
func TestOpenDropsTheRulesTypedInAGroupPolicy(t *testing.T) {
	const typed = `"permit":[{"domain":"ok.example"}],"deny":[{"domain":".bad.example"}],"permitRegex":[{"pattern":"^ok"}],"denyRegex":[{"pattern":"^bad"}]`
	dir := writeStore(t, `{"format":1,"revision":2,"projections":{"feeds/dnsbl":{"values":{"groups":[{"name":"Ads","action":"unbound"}]}},`+
		`"policy/clients":{"values":{"userGroups":[{"id":"g","name":"G","networks":[{"network":"192.0.2.0/24"}]}],"policies":[`+
		`{"id":"p","name":"P","enabled":true,"userGroups":[{"group":"g"}],"dnsblGroups":[{"group":"Ads"}],"regex":"on",`+typed+`},`+
		`{"id":"q","name":"Q","enabled":true,"userGroups":[{"group":"g"}],"regex":"off",`+typed+`}]}}}}`)
	st, err := Open(dir, Production())
	if err != nil {
		t.Fatalf("Open of a store holding typed rules: %v", err)
	}
	value := projection(t, get(t, st), "policy/clients").Value
	policies := items(value, "policies")
	if len(policies) != 2 || policies[0]["name"] != "P" || policies[1]["name"] != "Q" || len(texts(policies[0], "dnsblGroups", "group")) != 1 {
		t.Fatalf("policy/clients read as %s, want both policies and the group", jsonOf(t, value))
	}
	for _, p := range policies {
		for _, name := range []string{"permit", "deny", "permitRegex", "denyRegex", "regex"} {
			if got, ok := p[name]; ok {
				t.Errorf("%s holds %s = %v, want no such field", p["name"], name, got)
			}
		}
	}
	if _, err := st.Save(t.Context(), changes(t, `{"policy/clients": {"users": [{"name": "Kid", "identifiers": [{"identifier": "192.0.2.7"}]}]}}`)); err != nil {
		t.Fatalf("a save beside a policy that is left with nothing: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, storeFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "ok.example") || strings.Contains(string(raw), "enyRegex") {
		t.Errorf("the saved store still holds typed rules: %s", raw)
	}
	_, err = st.Save(t.Context(), changes(t, `{"policy/clients": {"policies": [{"id": "p", "dnsblGroups": []}, {"id": "q"}]}}`))
	if errs := validationErr(t, "Save", err); len(errs) != 1 || errs[0].Field != "policy/clients.policies[0].dnsblGroups" || errs[0].Code != "policy_decides_nothing" {
		t.Errorf("a change that leaves P with nothing answers %v, want policy_decides_nothing of P alone", errs)
	}
}
