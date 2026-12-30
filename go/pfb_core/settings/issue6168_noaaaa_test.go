package settings

import (
	"fmt"
	"reflect"
	"testing"
)

// Scenario Outline: what can have the action No AAAA (issue #6168)
// GIVEN an entry of a DNSBL group with that action
// WHEN it is saved
// THEN only a Custom Source of domains or TLDs is taken, and of its lines only those that say nothing or name one domain.
func TestOnlyACustomSourceOfDomainsOrTLDsCanBeNoAAAA(t *testing.T) {
	const action, line = "groups[0].entries[0].action no_aaaa_source", "feeds[0].text no_aaaa_line"
	source := func(more string) string { return feedJSON(typed, "Mine", `, "typed": true`+more) }
	for name, c := range map[string]struct {
		feed, entry string
		want        []string
	}{
		"domains": {source(`, "text": "# mine\nv4.example\n\n.v4all.example # and below\n.lan\nbücher.example"`), `"ref": "` + typed + `"`, nil},
		"TLDs":    {source(`, "content": "tlds", "text": "lan\n.xyz"`), `"ref": "` + typed + `"`, nil},
		"rules and addresses": {source(`, "text": "||ads.example^\n192.0.2.1\n@@||a.example^\nv4.example"`), `"ref": "` + typed + `"`,
			[]string{line, line, line}},
		"two names on a line": {source(`, "text": ".a.example .b.example\n0.0.0.0 c.example\nd.example#of e.example\n! two words\nv4.example # my player"`), `"ref": "` + typed + `"`,
			[]string{line, line, line}},
		"what the parser takes a domain from, or nothing": {source(`, "text": "https://a.example/\nfoo%20b.example\n0.0.0.0 localhost c.example\n@d.example\nlocalhost.localdomain"`),
			`"ref": "` + typed + `"`, []string{line, line, line, line}},
		"the header of an Adblock list": {source(`, "text": "[Adblock Plus 2.0]\nv4.example^\nv4.example"`), `"ref": "` + typed + `"`, []string{line, line}},
		"regular expressions":           {source(`, "content": "regex", "text": "^ads"`), `"ref": "` + typed + `"`, []string{action}},
		"a download":                    {feedJSON(typed, "Mine", aURL), `"ref": "` + typed + `"`, []string{action}},
		"a category":                    {source(`, "text": "v4.example"`), `"kind": "category", "ref": "ut1/games"`, []string{action}},
	} {
		value := fmt.Sprintf(`{"feeds": [%s], "groups": [{"name": "G", "action": "unbound", "entries": [{%s, "action": "noaaaa"}]}]}`, c.feed, c.entry)
		if got := saveShared(t, sharedStore(t), "feeds/dnsbl", value); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: expected %v, actual %v", name, c.want, got)
		}
	}
	if got, want := saveShared(t, sharedStore(t), "feeds/ipv4", fmt.Sprintf(`{"feeds": [%s], "groups": [{"name": "G", "entries": [{"ref": %q, "action": "noaaaa"}]}]}`,
		source(`, "text": "192.0.2.1"`), typed)), []string{"groups[0].entries[0].action unknown_field"}; !reflect.DeepEqual(got, want) {
		t.Errorf("an IP group: expected %v, actual %v", want, got)
	}
}

// Scenario: a Custom Source that denies becomes No AAAA
// GIVEN one with a rule WHEN its entry becomes No AAAA THEN the rule is refused, although the text is that of before.
func TestATextOfBeforeIsCheckedWhenItBecomesNoAAAA(t *testing.T) {
	st := sharedStore(t)
	value := func(action string) string {
		return fmt.Sprintf(`{"feeds": [%s], "groups": [{"name": "G", "action": "unbound", "entries": [{"ref": %q, "action": %q}]}]}`,
			feedJSON(typed, "Mine", `, "typed": true, "text": "||ads.example^"`), typed, action)
	}
	if errs := saveShared(t, st, "feeds/dnsbl", value("deny")); errs != nil {
		t.Fatal(errs)
	}
	if got, want := saveShared(t, st, "feeds/dnsbl", value("noaaaa")), []string{"feeds[0].text no_aaaa_line"}; !reflect.DeepEqual(got, want) {
		t.Errorf("expected %v, actual %v", want, got)
	}
}

// Scenario: a store from before the Custom Sources on No AAAA
// GIVEN a store that holds the list of the DNSBL page, and policies with No AAAA on, with a list, and off
// WHEN it opens
// THEN the lists are gone, a policy that had it on leaves it to its groups, and one that had it off still ignores the sources of the layers after it.
func TestOpenDropsTheNoAAAALists(t *testing.T) {
	const list = `"noAaaaList":[{"domain":"v4.example"}]`
	st, err := Open(writeStore(t, `{"format":1,"revision":2,"projections":{"dns":{"values":{"noAaaa":true,`+list+`}},"policy/clients":{"values":{"users":[{"name":"Kid","identifiers":[{"identifier":"192.0.2.10"}]}],"userGroups":[{"id":"g1","name":"Kids","users":[{"user":"Kid"}]}],"policies":[`+
		`{"id":"p1","name":"On","userGroups":[{"group":"g1"}],"cnameValidation":"off","noAaaa":"on",`+list+`},{"id":"p2","name":"Off","userGroups":[{"group":"g1"}],"noAaaa":"off",`+list+`}]}}}}`), Production())
	if err != nil {
		t.Fatal(err)
	}
	dns, err := st.GetClear("dns")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"noAaaa", "noAaaaList"} {
		if _, there := dns[name]; there {
			t.Errorf("dns.%s is still there", name)
		}
	}
	clients, err := st.GetClear("policy/clients")
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{FallThrough, "off"} {
		p := items(clients, "policies")[i]
		if _, there := p["noAaaaList"]; there || p["noAaaa"] != want {
			t.Errorf("the policy %s has noAaaa %v, and a list %v; want %s and none", p["name"], p["noAaaa"], there, want)
		}
	}
	if got, want := saveShared(t, st, "policy/clients", `{"policies": [{"id": "p2", "noAaaa": "on"}]}`), []string{"policies[0].noAaaa not_allowed"}; !reflect.DeepEqual(got, want) {
		t.Errorf("a policy that turns it on: expected %v, actual %v", want, got)
	}
}
