package settings

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
)

const (
	feedA = "11111111-1111-4111-8111-111111111111"
	feedB = "22222222-2222-4222-8222-222222222222"
	typed = "33333333-3333-4333-8333-333333333333"
)

func sharedStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(t.TempDir(), Production())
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
	return refusals(t, "Save", id, err)
}

// dryRunShared is saveShared without the write.
func dryRunShared(t *testing.T, st *Store, id, value string) []string {
	t.Helper()
	return refusals(t, "Validate", id, st.Validate(changes(t, fmt.Sprintf(`{%q: %s}`, id, value))))
}

func refusals(t *testing.T, call, id string, err error) []string {
	t.Helper()
	var got []string
	for _, f := range validationErr(t, call, err) {
		field, within := strings.CutPrefix(f.Field, id+".")
		if !within {
			t.Errorf("%s names the field %q, want one of %s", call, f.Field, id)
		}
		got = append(got, field+" "+f.Code)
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
		{"name": "One", "action": "Deny_Both", "cidrLimit": 24, "entries": [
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
	entryOf := func(more, enabled string) string {
		return fmt.Sprintf(`{"feeds": [%s], "groups": [{"name": "G", "entries": [{"ref": %q, "enabled": %s}]}]}`, feedJSON(feedA, "A", more), feedA, enabled)
	}
	own := func(more string) string { return feed(`, "typed": true, "text": "192.0.2.1"` + more) }
	ref := func(id string) string { return fmt.Sprintf(`{"kind": "feed", "ref": %q}`, id) }
	for _, c := range []struct{ name, projection, value, want string }{
		{"a feed that is not there", "feeds/ipv4", entry(ref(feedB)), "groups[0].entries[0].ref unknown_feed"},
		{"a feed twice in a group", "feeds/ipv4", entry(ref(feedA) + "," + ref(feedA)), "groups[0].entries[1].ref duplicate_key"},
		{"a feed with the name of another", "feeds/ipv4", fmt.Sprintf(`{"feeds": [%s, %s]}`, feedJSON(feedA, "A", aURL), feedJSON(feedB, "A", aURL)), "feeds[1].name duplicate_key"},
		{"a feed without a name", "feeds/ipv4", fmt.Sprintf(`{"feeds": [{"id": %q%s}]}`, feedA, aURL), "feeds[0].name required"},
		{"an id that is no UUID", "feeds/ipv4", fmt.Sprintf(`{"feeds": [%s]}`, feedJSON("A", "A", aURL)), "feeds[0].id pattern_mismatch"},
		{"a reserved name", "feeds/ipv4", fmt.Sprintf(`{"feeds": [%s]}`, feedJSON(feedA, "DNSBLIP", aURL)), "feeds[0].name reserved_value"},
		{"no url", "feeds/ipv4", entryOf("", "true"), "feeds[0].url url_required"},
		{"an API key to fill in", "feeds/ipv4", entryOf(`, "url": "https://a.example/_API_KEY_"`, "true"), "feeds[0].url api_key_placeholder"},
		{"text without typed", "feeds/ipv4", feed(aURL + `, "text": "192.0.2.1"`), "feeds[0].text not_of_a_download"},
		{"a typed feed with a url", "feeds/ipv4", own(aURL), "feeds[0].url not_of_a_typed_feed"},
		{"a typed feed on hold", "feeds/ipv4", own(`, "state": "hold"`), "feeds[0].state not_of_a_typed_feed"},
		{"a typed feed with an interface", "feeds/ipv4", own(`, "bindAddress": "192.0.2.1"`), "feeds[0].bindAddress not_of_a_typed_feed"},
		{"a typed feed from the catalog", "feeds/ipv4", own(fmt.Sprintf(`, "catalogFeed": %q`, feedB)), "feeds[0].catalogFeed not_of_a_typed_feed"},
		{"a typed feed without a certificate check", "feeds/ipv4", own(`, "skipCertificateCheck": true`), "feeds[0].skipCertificateCheck not_of_a_typed_feed"},
		{"a typed feed over old TLS", "feeds/ipv4", own(`, "allowOldTls": true`), "feeds[0].allowOldTls not_of_a_typed_feed"},
		{"a credential set without a certificate check", "feeds/ipv4", feed(aURL + `, "credential": "acme", "skipCertificateCheck": true`), "feeds[0].skipCertificateCheck not_with_a_credential_set"},
		{"a credential set over old TLS", "feeds/dnsbl", feed(aURL + `, "credential": "acme", "allowOldTls": true`), "feeds[0].allowOldTls not_with_a_credential_set"},
		{"the former state flex", "feeds/ipv4", feed(aURL + `, "state": "flex"`), "feeds[0].state not_allowed"},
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

// GIVEN a feed without an address, or whose address still asks for an API key
// WHEN no group has it on THEN the settings are taken, as they were with a row that was disabled: the user fills it in before switching it on.
func TestAFeedThatIsOffNeedsNoAddress(t *testing.T) {
	for _, more := range []string{"", `, "url": "https://a.example/_API_KEY_"`} {
		for _, groups := range []string{`[]`, fmt.Sprintf(`[{"name": "G", "action": "Deny_Both", "entries": [{"ref": %q, "enabled": false}]}]`, feedA)} {
			if errs := saveShared(t, sharedStore(t), "feeds/ipv4", fmt.Sprintf(`{"feeds": [%s], "groups": %s}`, feedJSON(feedA, "A", more), groups)); errs != nil {
				t.Errorf("a feed%s in the groups %s: %v, want it taken", more, groups, errs)
			}
		}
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
	for _, f := range Production().Projections[0].Fields[0].Items {
		feed[f.Name] = f.Default
	}
	feed["id"], feed["name"], feed["typed"], feed["text"] = typed, "Mine", true, "nonsense"
	values["feeds"] = []any{feed}
	stores(t, st, map[string]map[string]any{"feeds/ipv4": values})
	if errs := saveShared(t, st, "feeds/ipv4", fmt.Sprintf(`{"feeds": [{"id": %q, "name": "Renamed"}]}`, typed)); errs != nil {
		t.Errorf("renaming a feed whose stored text has a bad line: %v, want none", errs)
	}
}

// Scenario: a new entry is one that Core's data has (issues #6119, #6124)
// GIVEN settings with a country that the data lost, and a check of the data
// WHEN a save adds entries THEN the new one that the data lacks is refused alone; the one of before stays valid, in another group too;
// without data a new country is refused and a new AS number or category is not.
func TestANewEntryIsOneThatTheDataHas(t *testing.T) {
	groups := func(entries ...string) string {
		return `{"groups": [{"name": "One", "action": "Deny_Both", "entries": [{"kind": "country", "ref": "SU", "name": "nSU"}]},
			{"name": "Two", "action": "Deny_Both", "entries": [` + strings.Join(entries, ",") + `]}]}`
	}
	entry := func(kind, ref string) string {
		return fmt.Sprintf(`{"kind": %q, "ref": %q, "name": %q}`, kind, ref, "n"+ref)
	}
	st := sharedStore(t)
	if got := saveShared(t, st, "feeds/ipv4", groups()); got != nil {
		t.Fatalf("without a check: %q", got)
	}
	loaded := true
	st.UseData(func(_, ref string) (bool, bool) {
		return loaded && slices.Contains([]string{"NL", "AS13", "ut1/games"}, ref), loaded
	})
	for _, c := range []struct {
		projection, value string
		loaded            bool
		want              []string
	}{
		{"feeds/ipv4", groups(entry("country", "NL"), entry("asn", "AS14"), entry("country", "SU")), true, []string{"groups[1].entries[1].ref unknown_asn"}},
		{"feeds/ipv4", groups(entry("country", "XX")), true, []string{"groups[1].entries[0].ref unknown_country"}},
		{"feeds/ipv6", groups(entry("asn", "AS13")), true, []string{"groups[0].entries[0].ref unknown_country"}}, // new to this type
		{"feeds/dnsbl", `{"groups": [{"name": "D", "action": "unbound", "entries": [{"kind": "category", "ref": "ut1/none"}]}]}`, true, []string{"groups[0].entries[0].ref unknown_category"}},
		{"feeds/ipv4", groups(entry("country", "NL"), entry("asn", "AS14")), false, []string{"groups[1].entries[0].ref no_country_data"}},
		{"feeds/dnsbl", `{"groups": [{"name": "D", "action": "unbound", "entries": [{"kind": "category", "ref": "ut1/none"}]}]}`, false, nil},
		{"feeds/ipv4", groups(entry("country", "NL"), entry("asn", "AS13")), true, nil},
	} {
		loaded = c.loaded
		if got := dryRunShared(t, st, c.projection, c.value); !reflect.DeepEqual(got, c.want) {
			t.Errorf("dry run of %s with data %t = %q, want %q (issue #6638)", c.value, c.loaded, got, c.want)
		}
		if got := saveShared(t, st, c.projection, c.value); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s with data %t = %q, want %q", c.value, c.loaded, got, c.want)
		}
	}
}

// GIVEN a store that has not read the settings of the platform yet THEN its dry run cannot tell which entry is new, and refuses none (issue #6638).
// What the host refuses is refused all the same.
func TestADryRunBeforeTheFirstReadTakesEveryEntry(t *testing.T) {
	st, err := Open(t.TempDir(), Production())
	if err != nil {
		t.Fatal(err)
	}
	st.UseData(func(_, _ string) (bool, bool) { return false, true })
	if got := dryRunShared(t, st, "feeds/ipv4", `{"groups": [{"name": "One", "action": "Deny_Both", "entries": [{"kind": "country", "ref": "SU", "name": "nSU"}]}]}`); got != nil {
		t.Errorf("dry run = %q, want no refusal", got)
	}
	st.Refuse(func(_ string, _, _ map[string]any) []FieldError {
		return []FieldError{{Field: "groups[0].name", Code: "no"}}
	})
	if got := dryRunShared(t, st, "feeds/ipv4", `{"groups": []}`); !reflect.DeepEqual(got, []string{"groups[0].name no"}) {
		t.Errorf("dry run = %q, want the refusal of the host", got)
	}
}

// GIVEN shared feeds with a credential set or a list script that does not exist
// THEN the check of a document refuses those of a feed that a group which is on uses, once however many do, and of a country; no other.
func TestTheReferencesOfSharedFeedsAreChecked(t *testing.T) {
	doc := changes(t, `{"feeds/ipv4": {
		"feeds": [`+strings.Join([]string{
		feedJSON("11111111-1111-4111-8111-111111111111", "Used", `, "url": "https://a.example/{key}", "credential": "gone", "preScript": "ip_pre_gone.sh"`),
		feedJSON("22222222-2222-4222-8222-222222222222", "Off", `, "url": "https://b.example/", "preScript": "ip_pre_gone.sh"`),
		feedJSON("33333333-3333-4333-8333-333333333333", "Fine", `, "url": "https://c.example/", "preScript": "ip_pre_here.sh"`)}, ",")+`],
		"groups": [
			{"name": "One", "action": "Deny_Both", "entries": [{"ref": "11111111-1111-4111-8111-111111111111"}, {"ref": "33333333-3333-4333-8333-333333333333"},
				{"ref": "22222222-2222-4222-8222-222222222222", "enabled": false}, {"kind": "country", "ref": "NL", "name": "NL", "postScript": "ip_post_gone.sh"}]},
			{"name": "Two", "action": "Deny_Both", "entries": [{"ref": "11111111-1111-4111-8111-111111111111"}]},
			{"name": "Three", "action": "Disabled", "entries": [{"ref": "22222222-2222-4222-8222-222222222222"}]}]}}`)
	schema := Production()
	for _, p := range Production().Projections {
		if p.ID == "credentials" {
			schema.Projections = append(schema.Projections, p)
		}
	}
	errs, _, _ := CheckReferences(schema, doc, nil, feedbundle.Catalog{}, func(name, _, _ string) bool { return name == "ip_pre_here.sh" })
	var got []string
	for _, e := range errs {
		got = append(got, e.Field+" "+e.Code)
	}
	slices.Sort(got)
	want := []string{"feeds/ipv4.feeds[0].credential unknown_credential_set", "feeds/ipv4.feeds[0].preScript unknown_list_script",
		"feeds/ipv4.groups[0].entries[3].postScript unknown_list_script"}
	if !slices.Equal(got, want) {
		t.Errorf("refused %q, want %q", got, want)
	}
}

// GIVEN a DNSBL feed whose content is regular expressions or TLDs (issue #6162) WHEN it is saved THEN each line is checked as one of them, and only a
// typed DNSBL feed has a content.
func TestSharedFeedsContent(t *testing.T) {
	long := strings.Repeat("a", 201)
	for _, c := range []struct {
		projection, more, dns string
		want                  []string
	}{
		{"feeds/dnsbl", `, "typed": true, "content": "tlds", "text": "xyz # spam\n.lan\nco.uk"`, "", nil},
		{"feeds/dnsbl", `, "typed": true, "content": "tlds", "text": "xyz\n||lan^"`, "", []string{"feeds[0].text typed_line"}},
		{"feeds/dnsbl", `, "typed": true, "content": "regex", "text": "^ads[0-9]+\\. # Ad servers\n# off\n` + long + `"`, "", nil},
		{"feeds/dnsbl", `, "typed": true, "content": "regex", "text": "ok\na(\n(?=b)"`, "", []string{"feeds[0].text typed_regex", "feeds[0].text typed_regex"}},
		{"feeds/dnsbl", `, "typed": true, "content": "regex", "text": "a\u200bb"`, "", []string{"feeds[0].text typed_line"}},
		{"feeds/dnsbl", `, "typed": true, "content": "regex", "text": "ok\n` + long + `"`, `"dns": {"regexCap": true}, `, []string{"feeds[0].text typed_regex_too_long"}},
		// issue #6787: an Adblock expression between slashes is checked as a line of a list of expressions is
		{"feeds/dnsbl", `, "typed": true, "text": "example.com\n.example.net\n||example.org^\n@@||ok.example.org^$important\n/^ads[0-9]+\\./\n@@/^ok[0-9]+\\./\n! note\n# note\n"`, "", nil},
		{"feeds/dnsbl", `, "typed": true, "text": "/^bad(?=x)/\nexample.com\n@@/a(/\n/b(/$important"`, "", []string{"feeds[0].text typed_regex", "feeds[0].text typed_regex", "feeds[0].text typed_regex"}},
		{"feeds/dnsbl", `, "typed": true, "text": "/` + long + `/"`, `"dns": {"regexCap": true}, `, []string{"feeds[0].text typed_regex_too_long"}},
		{"feeds/dnsbl", `, "typed": true, "text": "/` + long + `/"`, "", nil},
		{"feeds/dnsbl", `, "typed": true, "text": "/^ads[0-9]/ # why\n@@/^ok[0-9]/$important\t# why\n/^bad(?=x)/ # why\n/a(/$important # why"`, "", []string{"feeds[0].text typed_regex", "feeds[0].text typed_regex"}},
		{"feeds/dnsbl", `, "typed": true, "content": "asn", "text": "x"`, "", []string{"feeds[0].content not_allowed"}},
		{"feeds/dnsbl", `, "content": "tlds"` + aURL, "", []string{"feeds[0].content not_of_a_download"}},
		{"feeds/ipv4", `, "typed": true, "content": "tlds", "text": "192.0.2.1"`, "", []string{"feeds[0].content unknown_field"}},
	} {
		st := sharedStore(t)
		_, err := st.Save(t.Context(), changes(t, fmt.Sprintf(`{%s%q: {"feeds": [%s]}}`, c.dns, c.projection, feedJSON(typed, "Mine", c.more))))
		var got []string
		for _, f := range validationErr(t, "Save", err) {
			got = append(got, strings.TrimPrefix(f.Field, c.projection+".")+" "+f.Code)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s%s: %v, want %v", c.dns, c.more, got, c.want)
		}
	}
}

// GIVEN a stored source WHEN its content or its text changes THEN what the change brings is checked: the whole text as the other content, but no pattern
// that the source had before, which the length limit may have come after.
func TestSharedFeedsContentChange(t *testing.T) {
	st := sharedStore(t)
	long := strings.Repeat("a", 201)
	for _, c := range []struct {
		change string
		want   []string
	}{
		{`"typed": true, "content": "regex", "text": "` + long + `\nads"`, nil},
		{`"text": "` + long + ` # named\nads\nmore"`, nil},
		{`"text": "` + long + `\nb` + long + `"`, []string{"feeds[0].text typed_regex_too_long"}},
		{`"content": "domains"`, []string{"feeds[0].text typed_line", "feeds[0].text typed_line", "feeds[0].text typed_line"}},
	} {
		if got := saveShared(t, st, "feeds/dnsbl", fmt.Sprintf(`{"feeds": [{"id": %q, "name": "Mine", %s}]}`, typed, c.change)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.change, got, c.want)
		}
		if _, err := st.Save(t.Context(), changes(t, `{"dns": {"regexCap": true}}`)); err != nil {
			t.Fatal(err)
		}
	}
}

// GIVEN a stored list of domains with an Adblock expression that DNSBL cannot use, of before it was refused (issue #6787) WHEN the list changes THEN
// that line stands in no save's way, and a new one is refused.
func TestAnAdblockExpressionOfBeforeStandsInNoSavesWay(t *testing.T) {
	st := sharedStore(t)
	long := strings.Repeat("a", 201)
	if got := saveShared(t, st, "feeds/dnsbl", fmt.Sprintf(`{"feeds": [{"id": %q, "name": "Mine", "typed": true, "text": "/%s/"}]}`, typed, long)); got != nil {
		t.Fatal(got)
	}
	if _, err := st.Save(t.Context(), changes(t, `{"dns": {"regexCap": true}}`)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		text string
		want []string
	}{
		{`/` + long + `/\nexample.com`, nil},
		{`/` + long + `/\n/b` + long + `/`, []string{"feeds[0].text typed_regex_too_long"}},
	} {
		if got := saveShared(t, st, "feeds/dnsbl", fmt.Sprintf(`{"feeds": [{"id": %q, "name": "Mine", "text": "%s"}]}`, typed, c.text)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.text, got, c.want)
		}
	}
}

// GIVEN a Custom List of domains WHEN a changed text has an Adblock rule that DNSBL ignores (issue #6796) THEN the save refuses it, and takes each one
// that DNSBL uses; a line that the text had before stands in no save's way.
func TestACustomListTakesNoRuleThatIsIgnored(t *testing.T) {
	st := sharedStore(t)
	save := func(lines ...string) []string {
		text, _ := json.Marshal(strings.Join(lines, "\n"))
		return saveShared(t, st, "feeds/dnsbl", fmt.Sprintf(`{"feeds": [{"id": %q, "name": "Mine", "typed": true, "text": %s}]}`, typed, text))
	}
	refused := []string{"feeds[0].text typed_line"}
	for _, line := range []string{
		`/^ads[0-9]+\./$script`, `@@/^bad(?=x)`, "||ads.example.com^$third-party", "||ads*.example.com^$script", "||example.com/ads*", "||*^", "||ads*.müll*.de^",
		"||10.0.*^", "@@|example.com^", "example.com##.ad", "||ads*.example.com^$badfilter", "||acrxnews", "||acrxnews.^", "||142.91.159.",
		"||example.org^$denyallow=skip.example.org|", "/example/$denyallow=~skip.example.org", "*$denyallow=~com",
		"||93.184.216.34^$denyallow=", `/^` + strings.Repeat("a", 64) + `\.org$/$denyallow=skip.example.org`,
	} {
		if got := save(line); !reflect.DeepEqual(got, refused) {
			t.Errorf("%s: %v, want %v", line, got, refused)
		}
	}
	used := []string{"||ads*.example.com^", "@@||email.microsoft*.com^ # mine", "||*.loan^", "||ads*.müller.de^", "||*.stats.", "||müller.de^", "||ads*.example.com^$important",
		`/^ads[0-9]+\./$important`, "||192.0.2.1^", ".example.net^", "@@|example.org^|", "! note", "# note", "plain.example", "||acrxnews.", "@@||acrxnews. # mine",
		"||example.org^$denyallow=skip.example.org", "/example/$denyallow=skip.example.org", "*$denyallow=example.* # scope"}
	if got := save(used...); got != nil {
		t.Errorf("rules that DNSBL uses: %v, want none refused", got)
	}

	values, err := st.GetClear("feeds/dnsbl")
	if err != nil {
		t.Fatal(err)
	}
	values["feeds"].([]any)[0].(map[string]any)["text"] = "example.com##.ad\n||a.example^$script\n||b.example^$script # old"
	stores(t, st, map[string]map[string]any{"feeds/dnsbl": values})
	if got := save("||a.example^$script # why", "||b.example^$script", "example.com##.ad", "new.example"); got != nil {
		t.Errorf("beside a line of before: %v, want none refused", got)
	}
	if got := save("example.com##.ad", "example.com##.new"); !reflect.DeepEqual(got, refused) {
		t.Errorf("a new line beside one of before: %v, want %v", got, refused)
	}
}

func TestACustomListChecksTheStagedConditionalRegexLength(t *testing.T) {
	st := sharedStore(t)
	line := "|" + strings.Repeat(strings.Repeat("ä", 45)+".", 4) + "org$denyallow=skip.example.org"
	_, err := st.Save(t.Context(), changes(t, fmt.Sprintf(`{"dns":{"regexCap":true},"feeds/dnsbl":{"feeds":[{"id":%q,"name":"Mine","typed":true,"text":%q}]}}`, typed, line)))
	errors := validationErr(t, "Save", err)
	if len(errors) != 1 || errors[0].Code != "typed_regex_too_long" {
		t.Errorf("save returned %v, want the regex length refusal", errors)
	}
}

func TestSharedFeedAndGroupNameLengthLimits(t *testing.T) {
	st := sharedStore(t)
	at128 := strings.Repeat("a", 128)
	at129 := strings.Repeat("a", 129)
	at24 := strings.Repeat("g", 24)
	at25 := strings.Repeat("g", 25)

	if got := saveShared(t, st, "feeds/ipv4", fmt.Sprintf(`{"feeds": [{"id": %q, "name": %q, "url": "https://lists.example/a.txt"}]}`, feedA, at128)); got != nil {
		t.Errorf("128-char IP feed name refused: %v", got)
	}
	if got := saveShared(t, st, "feeds/ipv4", fmt.Sprintf(`{"feeds": [{"id": %q, "name": %q, "url": "https://lists.example/a.txt"}]}`, feedA, at129)); !reflect.DeepEqual(got, []string{"feeds[0].name pattern_mismatch"}) {
		t.Errorf("129-char IP feed name: %v, want [feeds[0].name pattern_mismatch]", got)
	}

	if got := saveShared(t, st, "feeds/dnsbl", fmt.Sprintf(`{"feeds": [{"id": %q, "name": %q, "typed": true}], "groups": [{"name": %q, "action": "unbound"}]}`, typed, at128, at128)); got != nil {
		t.Errorf("128-char DNS feed/group name refused: %v", got)
	}
	if got := saveShared(t, st, "feeds/dnsbl", fmt.Sprintf(`{"feeds": [{"id": %q, "name": %q, "typed": true}]}`, typed, at129)); !reflect.DeepEqual(got, []string{"feeds[0].name pattern_mismatch"}) {
		t.Errorf("129-char DNS feed name: %v, want [feeds[0].name pattern_mismatch]", got)
	}
	if got := saveShared(t, st, "feeds/dnsbl", fmt.Sprintf(`{"groups": [{"name": %q, "action": "unbound"}]}`, at129)); !reflect.DeepEqual(got, []string{"groups[0].name pattern_mismatch"}) {
		t.Errorf("129-char DNS group name: %v, want [groups[0].name pattern_mismatch]", got)
	}

	if got := saveShared(t, st, "feeds/ipv4", fmt.Sprintf(`{"groups": [{"name": %q, "action": "Deny_Inbound", "entries": [{"kind": "asn", "ref": "AS64500", "name": %q}]}]}`, at24, at128)); got != nil {
		t.Errorf("24-char IP group / 128-char entry name refused: %v", got)
	}
	if got := saveShared(t, st, "feeds/ipv4", fmt.Sprintf(`{"groups": [{"name": %q, "action": "Deny_Inbound"}]}`, at25)); !reflect.DeepEqual(got, []string{"groups[0].name pattern_mismatch"}) {
		t.Errorf("25-char IP group name: %v, want [groups[0].name pattern_mismatch]", got)
	}
	if got := saveShared(t, st, "feeds/ipv4", fmt.Sprintf(`{"groups": [{"name": %q, "action": "Deny_Inbound", "entries": [{"kind": "asn", "ref": "AS64500", "name": %q}]}]}`, at24, at129)); !reflect.DeepEqual(got, []string{"groups[0].entries[0].name pattern_mismatch"}) {
		t.Errorf("129-char IP entry name: %v, want [groups[0].entries[0].name pattern_mismatch]", got)
	}
}
