package settings

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const (
	feedA = "11111111-1111-4111-8111-111111111111"
	feedB = "22222222-2222-4222-8222-222222222222"
	typed = "33333333-3333-4333-8333-333333333333"
)

func sharedStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(t.TempDir(), SharedFeeds())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Initialize(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	return st
}

// saveShared saves one projection and returns the refusals, each as "field code".
func saveShared(t *testing.T, st *Store, id, value string) []string {
	t.Helper()
	_, err := st.Save(t.Context(), changes(t, fmt.Sprintf(`{%q: %s}`, id, value)))
	var got []string
	for _, f := range validationErr(t, "Save", err) {
		got = append(got, strings.TrimPrefix(f.Field, id+".")+" "+f.Code)
	}
	return got
}

func feedJSON(id, name, more string) string {
	return fmt.Sprintf(`{"id": %q, "name": %q%s}`, id, name, more)
}

const aURL = `, "url": "https://a.example/list"`

// One feed is used by two groups, each with its own switch, beside entries of the other kinds, and reads back as it was saved.
func TestSharedFeedsSaveAndRead(t *testing.T) {
	st := sharedStore(t)
	ip := fmt.Sprintf(`{"feeds": [%s, %s], "groups": [
		{"name": "One", "action": "Deny_Both", "suppressionCidr": 24, "entries": [
			{"kind": "feed", "ref": %q}, {"kind": "country", "ref": "NL", "name": "NL_v4"}, {"kind": "asn", "ref": "AS64500", "name": "Example"}]},
		{"name": "Two", "action": "Permit_Inbound", "entries": [{"kind": "feed", "ref": %q, "enabled": false}, {"kind": "feed", "ref": %q}]}]}`,
		feedJSON(feedA, "A", aURL+`, "updateFrequency": "EveryDay", "ownTime": true, "hour": 3, "minute": 15, "bindAddress": "192.0.2.1"`),
		feedJSON(typed, "Mine", `, "typed": true, "text": "192.0.2.0/24 # net\nwww.example.com", "updateFrequency": "01hour"`), feedA, feedA, typed)
	if errs := saveShared(t, st, "feeds/ipv4", ip); errs != nil {
		t.Fatalf("Save = %v, want none", errs)
	}
	dnsbl := fmt.Sprintf(`{"feeds": [%s], "groups": [{"name": "UT1", "action": "unbound", "entries": [
		{"kind": "category", "ref": "ut1/adult"}, {"kind": "category", "ref": "ut1/mixed_adult", "enabled": false}, {"kind": "feed", "ref": %q, "action": "permit"}]}]}`,
		feedJSON(feedA, "A", aURL), feedA)
	if errs := saveShared(t, st, "feeds/dnsbl", dnsbl); errs != nil {
		t.Fatalf("Save = %v, want none", errs)
	}
	values, err := st.GetClear("feeds/ipv4")
	if err != nil {
		t.Fatal(err)
	}
	groups := items(values, "groups")
	if got := texts(groups[0], "entries", "ref"); !reflect.DeepEqual(got, []string{feedA, "NL", "AS64500"}) {
		t.Errorf("entries of One = %v", got)
	}
	if first, second := items(groups[0], "entries")[0], items(groups[1], "entries")[0]; first["enabled"] != true || second["enabled"] != false {
		t.Errorf("the feed is on = %v and %v, want true in One and false in Two", first["enabled"], second["enabled"])
	}
	if f := items(values, "feeds")[0]; f["hour"] != int64(3) || f["updateFrequency"] != "EveryDay" || f["state"] != "enabled" {
		t.Errorf("feed A = %v", f)
	}
}

func TestSharedFeedsRefusals(t *testing.T) {
	entry := func(e string) string {
		return fmt.Sprintf(`{"feeds": [%s], "groups": [{"name": "G", "entries": [%s]}]}`, feedJSON(feedA, "A", aURL), e)
	}
	feed := func(more string) string { return fmt.Sprintf(`{"feeds": [%s]}`, feedJSON(feedA, "A", more)) }
	own := func(more string) string { return feed(`, "typed": true, "text": "192.0.2.1"` + more) }
	ref := func(id string) string { return fmt.Sprintf(`{"kind": "feed", "ref": %q}`, id) }
	for _, c := range []struct{ name, projection, value, want string }{
		{"a feed that is not there", "feeds/ipv4", entry(ref(feedB)), "groups[0].entries[0].ref unknown_feed"},
		{"a feed twice in a group", "feeds/ipv4", entry(ref(feedA) + "," + ref(feedA)), "groups[0].entries[1].ref duplicate_key"},
		{"a feed with the name of another", "feeds/ipv4", fmt.Sprintf(`{"feeds": [%s, %s]}`, feedJSON(feedA, "A", aURL), feedJSON(feedB, "A", aURL)), "feeds[1].name duplicate_key"},
		{"a feed without a name", "feeds/ipv4", fmt.Sprintf(`{"feeds": [{"id": %q%s}]}`, feedA, aURL), "feeds[0].name required"},
		{"an id that is no UUID", "feeds/ipv4", fmt.Sprintf(`{"feeds": [%s]}`, feedJSON("A", "A", aURL)), "feeds[0].id pattern_mismatch"},
		{"a reserved name", "feeds/ipv4", fmt.Sprintf(`{"feeds": [%s]}`, feedJSON(feedA, "DNSBLIP", aURL)), "feeds[0].name reserved_value"},
		{"no url", "feeds/ipv4", feed(""), "feeds[0].url url_required"},
		{"an API key to fill in", "feeds/ipv4", feed(`, "url": "https://a.example/_API_KEY_"`), "feeds[0].url api_key_placeholder"},
		{"text without typed", "feeds/ipv4", feed(aURL + `, "text": "192.0.2.1"`), "feeds[0].text not_of_a_download"},
		{"a typed feed with a url", "feeds/ipv4", own(aURL), "feeds[0].url not_of_a_typed_feed"},
		{"a typed feed on hold", "feeds/ipv4", own(`, "state": "hold"`), "feeds[0].state not_of_a_typed_feed"},
		{"a typed feed with an interface", "feeds/ipv4", own(`, "bindAddress": "192.0.2.1"`), "feeds[0].bindAddress not_of_a_typed_feed"},
		{"a typed feed from the catalog", "feeds/ipv4", own(fmt.Sprintf(`, "catalogFeed": %q`, feedB)), "feeds[0].catalogFeed not_of_a_typed_feed"},
		{"a variant of itself", "feeds/ipv4", feed(aURL + fmt.Sprintf(`, "catalogFeed": %q`, feedA)), "feeds[0].catalogFeed variant_of_itself"},
		{"a bind address that is none", "feeds/ipv4", feed(aURL + `, "bindAddress": "wan"`), "feeds[0].bindAddress invalid_bind_address"},
		{"a time off the quarter hour", "feeds/ipv4", feed(aURL + `, "minute": 20`), "feeds[0].minute not_a_quarter_hour"},
		{"a format that is no longer one", "feeds/ipv4", feed(aURL + `, "format": "whois"`), "feeds[0].format not_allowed"},
		{"a country in a DNSBL group", "feeds/dnsbl", entry(`{"kind": "country", "ref": "NL"}`), "groups[0].entries[0].kind not_allowed"},
		{"a category in an IP group", "feeds/ipv6", entry(`{"kind": "category", "ref": "ut1/adult"}`), "groups[0].entries[0].kind not_allowed"},
		{"a category without a provider", "feeds/dnsbl", entry(`{"kind": "category", "ref": "adult"}`), "groups[0].entries[0].ref entry_reference"},
		{"a country that is no code", "feeds/ipv4", entry(`{"kind": "country", "ref": "../NL", "name": "NL"}`), "groups[0].entries[0].ref entry_reference"},
		{"an AS number that is none", "feeds/ipv4", entry(`{"kind": "asn", "ref": "64500", "name": "X"}`), "groups[0].entries[0].ref entry_reference"},
		{"a country without a name", "feeds/ipv4", entry(`{"kind": "country", "ref": "NL"}`), "groups[0].entries[0].name required"},
		{"a name for a feed in a group", "feeds/ipv4", entry(fmt.Sprintf(`{"kind": "feed", "ref": %q, "name": "B"}`, feedA)), "groups[0].entries[0].name not_of_a_feed_entry"},
		{"a script for a feed in a group", "feeds/ipv4", entry(fmt.Sprintf(`{"kind": "feed", "ref": %q, "preScript": "x.star"}`, feedA)), "groups[0].entries[0].preScript not_of_a_feed_entry"},
		{"a country with the name of a feed of the group", "feeds/ipv4", entry(ref(feedA) + `, {"kind": "country", "ref": "NL", "name": "A"}`), "groups[0].entries[1].name duplicate_key"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := saveShared(t, sharedStore(t), c.projection, c.value); !reflect.DeepEqual(got, []string{c.want}) {
				t.Errorf("refusals = %v, want [%s]", got, c.want)
			}
		})
	}
}

// Two groups can have the same country under names of their own, and an IP type's group names stay within PF's limit.
func TestSharedFeedsGroups(t *testing.T) {
	st := sharedStore(t)
	both := `{"groups": [{"name": "One", "entries": [{"kind": "country", "ref": "NL", "name": "NL"}]}, {"name": "Two", "entries": [{"kind": "country", "ref": "NL", "name": "NL"}]}]}`
	if errs := saveShared(t, st, "feeds/ipv6", both); errs != nil {
		t.Errorf("the same country in two groups: %v", errs)
	}
	for name, want := range map[string]string{strings.Repeat("a", 25): "groups[0].name pattern_mismatch", "Top": "groups[0].name reserved_group_name"} {
		if got := saveShared(t, st, "feeds/ipv4", fmt.Sprintf(`{"groups": [{"name": %q}]}`, name)); !reflect.DeepEqual(got, []string{want}) {
			t.Errorf("group %s: %v, want [%s]", name, got, want)
		}
	}
}

// Deleting a feed that a group still names is refused, and its credentials are write-only.
func TestSharedFeedsKeepAFeedInUse(t *testing.T) {
	st := sharedStore(t)
	value := fmt.Sprintf(`{"feeds": [%s], "groups": [{"name": "G", "entries": [{"kind": "feed", "ref": %q}]}]}`, feedJSON(feedA, "A", aURL+`, "credentials": "u:p"`), feedA)
	if errs := saveShared(t, st, "feeds/dnsbl", value); errs != nil {
		t.Fatal(errs)
	}
	if got := saveShared(t, st, "feeds/dnsbl", `{"feeds": []}`); !reflect.DeepEqual(got, []string{"groups[0].entries[0].ref unknown_feed"}) {
		t.Errorf("deleting a feed in use: %v", got)
	}
	shown, _ := json.Marshal(get(t, st, "feeds/dnsbl"))
	if strings.Contains(string(shown), "u:p") {
		t.Errorf("a read shows the credentials: %s", shown)
	}
}

// A name in a typed IP feed is looked up again and again, so Never is refused; without a name the frequency says nothing.
func TestSharedFeedsTypedText(t *testing.T) {
	for _, c := range []struct {
		projection, text, frequency string
		want                        []string
	}{
		{"feeds/ipv4", "192.0.2.1\nwww.example.com", "Never", []string{"feeds[0].updateFrequency lookup_frequency"}},
		{"feeds/ipv4", "192.0.2.1\nwww.example.com", "Weekly", nil},
		{"feeds/ipv4", "192.0.2.1 # www.example.com", "Never", nil},
		{"feeds/dnsbl", "www.example.com", "Never", nil},
		{"feeds/ipv4", "192.0.2.1\n2001:db8::1\n\nAS64500\n192.0.2.0/33", "Never",
			[]string{"feeds[0].text typed_other_family", "feeds[0].text typed_as_number", "feeds[0].text typed_line"}},
		{"feeds/dnsbl", "no domain", "Never", []string{"feeds[0].text typed_line"}},
	} {
		value := fmt.Sprintf(`{"feeds": [%s]}`, feedJSON(typed, "Mine", fmt.Sprintf(`, "typed": true, "text": %q, "updateFrequency": %q`, c.text, c.frequency)))
		if got := saveShared(t, sharedStore(t), c.projection, value); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %q, %s: %v, want %v", c.projection, c.text, c.frequency, got, c.want)
		}
	}
}

// A refusal names the line, and text that a save does not change is not checked again: stored text of before still loads and saves.
func TestSharedFeedsTypedLines(t *testing.T) {
	st := sharedStore(t)
	_, err := st.Save(t.Context(), changes(t, fmt.Sprintf(`{"feeds/ipv4": {"feeds": [%s]}}`, feedJSON(typed, "Mine", `, "typed": true, "text": "192.0.2.1\nnonsense"`))))
	if errs := validationErr(t, "Save", err); len(errs) != 1 || !strings.Contains(errs[0].Message, "line 2") || !strings.Contains(errs[0].Message, "nonsense") {
		t.Errorf("Save = %v, want one refusal that names line 2", errs)
	}
	values, err := st.GetClear("feeds/ipv4")
	if err != nil {
		t.Fatal(err)
	}
	feed := map[string]any{}
	for _, f := range SharedFeeds().Projections[0].Fields[0].Items {
		feed[f.Name] = f.Default
	}
	feed["id"], feed["name"], feed["typed"], feed["text"] = typed, "Mine", true, "nonsense"
	values["feeds"] = []any{feed}
	stores(t, st, map[string]map[string]any{"feeds/ipv4": values})
	if errs := saveShared(t, st, "feeds/ipv4", fmt.Sprintf(`{"feeds": [{"id": %q, "name": "Renamed"}]}`, typed)); errs != nil {
		t.Errorf("renaming a feed whose stored text has a bad line: %v, want none", errs)
	}
}
