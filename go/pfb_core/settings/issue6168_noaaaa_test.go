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
		"regular expressions": {source(`, "content": "regex", "text": "^ads"`), `"ref": "` + typed + `"`, []string{action}},
		"a download":          {feedJSON(typed, "Mine", aURL), `"ref": "` + typed + `"`, []string{action}},
		"a category":          {source(`, "text": "v4.example"`), `"kind": "category", "ref": "ut1/games"`, []string{action}},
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
