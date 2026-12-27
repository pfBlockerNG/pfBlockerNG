package settings

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
)

// WHEN a feed names a feed of the catalog by its ID THEN Core's own reads give it the catalog's source or script, each only when the
// feed asks for it, and else what it was saved with. What the store holds stays as stored (#5692).
func TestAFeedTakesWhatItAsksForFromTheCatalog(t *testing.T) {
	catalog := feedbundle.Catalog{Feeds: map[string]map[string]feedbundle.Source{
		"ipv4": {
			"plain":  {URL: "https://new.example/list"},
			"keyed":  {URL: "https://new.example/{key}", Credential: "acme", BasicUser: "user", BasicPassword: "pass", Headers: map[string]string{"X-B": "{b}", "X-A": "a"}, Script: "ip_pre_pfB_New.star"},
			"to_ask": {URL: "https://new.example/?key=_API_KEY_", Script: "ip_pre_pfB_New.star"},
		},
		"ipv6": {"six": {URL: "https://six.example/"}},
	}}
	const saved = `"url":"https://old.example/list","preScript":"ip_pre_mine.star"`
	for name, tc := range map[string]struct{ feed, want string }{
		"the catalog's source": {saved + `,"catalogFeed":"plain","catalogSource":true`,
			`{"url":"https://new.example/list","preScript":"ip_pre_mine.star"}`},
		"the catalog's script": {saved + `,"catalogFeed":"keyed","catalogScript":true`,
			`{"url":"https://old.example/list","preScript":"ip_pre_pfB_New.star"}`},
		"a catalog feed without a script": {saved + `,"catalogFeed":"plain","catalogScript":true`,
			`{"url":"https://old.example/list","preScript":""}`},
		"a source of its own": {saved + `,"catalogFeed":"plain"`,
			`{"url":"https://old.example/list","preScript":"ip_pre_mine.star"}`},
		"the source is replaced as a whole": {`"url":"https://old.example/list","credentials":"me:secret","catalogFeed":"keyed","catalogSource":true`,
			`{"url":"https://new.example/{key}","preScript":"","credential":"acme","basicUser":"user","basicPassword":"pass","headers":[{"name":"X-A","value":"a"},{"name":"X-B","value":"{b}"}]}`},
		"a credential set the catalog no longer uses": {`"url":"https://old.example/{key}","credential":"acme","basicUser":"user","basicPassword":"pw","headers":[{"name":"X","value":"{key}"}],"catalogFeed":"plain","catalogSource":true`,
			`{"url":"https://new.example/list","preScript":""}`},
		"an ID that the catalog does not have": {saved + `,"catalogFeed":"gone","catalogSource":true,"catalogScript":true`,
			`{"url":"https://old.example/list","preScript":"ip_pre_mine.star"}`},
		"an ID of another kind of list": {saved + `,"catalogFeed":"six","catalogSource":true`,
			`{"url":"https://old.example/list","preScript":"ip_pre_mine.star"}`},
		"a format that is no catalog download": {`"url":"AS13335","format":"asn","catalogFeed":"keyed","catalogSource":true`,
			`{"url":"AS13335","preScript":""}`},
		"a catalog URL that the user has to fill in": {saved + `,"catalogFeed":"to_ask","catalogSource":true,"catalogScript":true`,
			`{"url":"https://old.example/list","preScript":"ip_pre_pfB_New.star"}`},
		"no ID": {saved + `,"catalogSource":true,"catalogScript":true`,
			`{"url":"https://old.example/list","preScript":"ip_pre_mine.star"}`},
	} {
		t.Run(name, func(t *testing.T) {
			st := open(t, t.TempDir())
			if _, err := st.Initialize(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			groups := json.RawMessage(`[{"name":"G","feeds":[{"header":"F",` + tc.feed + `}]}]`)
			if _, err := st.Save(t.Context(), map[string]map[string]json.RawMessage{"feeds/ipv4": {"groups": groups}}); err != nil {
				t.Fatal(err)
			}
			read := func() string {
				t.Helper()
				values, err := st.GetClear("feeds/ipv4")
				if err != nil {
					t.Fatal(err)
				}
				feed := values["groups"].([]any)[0].(map[string]any)["feeds"].([]any)[0].(map[string]any)
				got := map[string]any{"url": feed["url"], "preScript": feed["preScript"]}
				for _, field := range []string{"credentials", "credential", "basicUser", "basicPassword"} {
					if feed[field] != "" {
						got[field] = feed[field]
					}
				}
				if len(feed["headers"].([]any)) > 0 {
					got["headers"] = feed["headers"]
				}
				return jsonOf(t, got)
			}
			before := read()
			st.UseCatalog(catalog)
			var want any
			if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
				t.Fatal(err)
			}
			if got := read(); got != jsonOf(t, want) {
				t.Errorf("read  %s\nwant  %s", got, jsonOf(t, want))
			}
			st.UseCatalog(feedbundle.Catalog{})
			if again := read(); again != before {
				t.Errorf("the store now holds %s, want what was saved, %s", again, before)
			}
		})
	}
}

// WHEN a save names a feed of the catalog by something that is no ID THEN it is refused, whatever backend keeps the settings (#5692).
func TestACatalogFeedIsNamedByAnID(t *testing.T) {
	st := open(t, t.TempDir())
	if _, err := st.Initialize(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	for id, valid := range map[string]bool{"spamhaus_drop": true, "": true, "Spamhaus DROP": false, "a\n": false} {
		feed, _ := json.Marshal([]any{map[string]any{"name": "G", "feeds": []any{map[string]any{"header": "F", "url": "https://a.example/", "catalogFeed": id}}}})
		_, err := st.Save(t.Context(), map[string]map[string]json.RawMessage{"feeds/ipv4": {"groups": feed}})
		if (err == nil) != valid {
			t.Errorf("catalogFeed %q: %v", id, err)
		}
	}
}

// WHEN a shared feed has the ID of a feed of the catalog THEN Core's own reads give it the catalog's source and script, whatever was stored
// (issue #6119); a variant, a Custom Source and a feed that the catalog does not have keep their own, and a feed whose URL the user fills in
// keeps that.
func TestASharedFeedFollowsTheCatalogByItsID(t *testing.T) {
	id := func(n string) string { return strings.Repeat(n, 8) + "-1111-4111-8111-111111111111" }
	st, err := Open(t.TempDir(), SharedFeeds())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Initialize(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	const saved = `"url":"https://old.example/list","credentials":"me:secret","preScript":"ip_pre_mine.star","updateFrequency":"EveryDay"`
	feeds := `[{"id":"` + id("1") + `","name":"Followed",` + saved + `},{"id":"` + id("2") + `","name":"Filled",` + saved + `},
		{"id":"` + id("3") + `","name":"Variant","catalogFeed":"` + id("1") + `",` + saved + `},{"id":"` + id("4") + `","name":"Gone",` + saved + `}]`
	if _, err := st.Save(t.Context(), map[string]map[string]json.RawMessage{"feeds/ipv4": {"feeds": json.RawMessage(feeds)}}); err != nil {
		t.Fatal(err)
	}
	st.UseCatalog(feedbundle.Catalog{Feeds: map[string]map[string]feedbundle.Source{"ipv4": {
		id("1"): {URL: "https://new.example/{key}", Credential: "acme", BasicUser: "user", BasicPassword: "pass", Headers: map[string]string{"X-A": "a"}, Script: "ip_pre_pfB_New.star"},
		id("2"): {URL: "https://new.example/?key=_API_KEY_", Script: "ip_pre_pfB_New.star"},
	}}})
	values, err := st.GetClear("feeds/ipv4")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"https://new.example/{key}  acme user pass 1 ip_pre_pfB_New.star", "https://old.example/list me:secret    0 ip_pre_pfB_New.star",
		"https://old.example/list me:secret    0 ip_pre_mine.star", "https://old.example/list me:secret    0 ip_pre_mine.star"}
	for i, f := range items(values, "feeds") {
		if got := fmt.Sprintf("%s %s %s %s %s %d %s", f["url"], f["credentials"], f["credential"], f["basicUser"], f["basicPassword"], len(f["headers"].([]any)), f["preScript"]); got != want[i] {
			t.Errorf("%s = %q, want %q", f["name"], got, want[i])
		}
	}
}
