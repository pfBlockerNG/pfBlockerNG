package settings

import (
	"encoding/json"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
)

// WHEN a save names the catalog feed of a variant by something that is no ID THEN it is refused, whatever backend keeps the settings (#5692).
func TestACatalogFeedIsNamedByAnID(t *testing.T) {
	st, _ := initialized(t)
	for id, valid := range map[string]bool{feedB: true, "": true, "spamhaus_drop": false, "Spamhaus DROP": false, feedB + "\n": false} {
		feeds := jsonOf(t, []any{map[string]any{"id": feedA, "name": "F", "url": "https://a.example/", "catalogFeed": id}})
		if _, err := st.Save(t.Context(), changes(t, `{"feeds/ipv4": {"feeds": `+feeds+`}}`)); (err == nil) != valid {
			t.Errorf("catalogFeed %q: %v", id, err)
		}
	}
}

// WHEN a feed has the ID of a feed of the catalog THEN Core's own reads give it the catalog's source and script, whatever was stored (issues
// #5692, #6119); a variant and a feed that the catalog of the type does not have keep their own, and a feed whose URL the user fills in keeps
// that. What the store holds stays as stored.
func TestASharedFeedFollowsTheCatalogByItsID(t *testing.T) {
	const (
		plain, keyed, toAsk, six = "44444444-4444-4444-8444-444444444444", "55555555-5555-4555-8555-555555555555",
			"66666666-6666-4666-8666-666666666666", "77777777-7777-4777-8777-777777777777"
		saved = `, "url": "https://old.example/list", "preScript": "ip_pre_mine.star"`
	)
	catalog := feedbundle.Catalog{Feeds: map[string]map[string]feedbundle.Source{
		"ipv4": {
			plain: {URL: "https://new.example/list"},
			keyed: {URL: "https://new.example/{key}", Credential: "acme", BasicUser: "user", BasicPassword: "pass",
				Headers: map[string]string{"X-B": "{b}", "X-A": "a"}, Script: "ip_pre_pfB_New.star"},
			toAsk: {URL: "https://new.example/?key=_API_KEY_", Script: "ip_pre_pfB_New.star"},
		},
		"ipv6": {six: {URL: "https://six.example/"}},
	}}
	for name, tc := range map[string]struct{ id, feed, want string }{
		"the catalog's source, without a script": {plain, saved, `{"url":"https://new.example/list","preScript":""}`},
		"the source is replaced as a whole": {keyed, saved + `, "credentials": "me:secret"`,
			`{"url":"https://new.example/{key}","preScript":"ip_pre_pfB_New.star","credential":"acme","basicUser":"user","basicPassword":"pass",
				"headers":[{"name":"X-A","value":"a"},{"name":"X-B","value":"{b}"}]}`},
		"a credential set the catalog no longer uses": {plain, `, "url": "https://old.example/{key}", "credential": "acme",
			"basicUser": "user", "basicPassword": "pw", "headers": [{"name": "X", "value": "{key}"}]`,
			`{"url":"https://new.example/list","preScript":""}`},
		"a variant": {feedA, saved + `, "credentials": "me:secret", "catalogFeed": "` + keyed + `"`,
			`{"url":"https://old.example/list","preScript":"ip_pre_mine.star","credentials":"me:secret"}`},
		"an ID that the catalog does not have": {feedA, saved, `{"url":"https://old.example/list","preScript":"ip_pre_mine.star"}`},
		"an ID of another kind of list":        {six, saved, `{"url":"https://old.example/list","preScript":"ip_pre_mine.star"}`},
		"a catalog URL that the user has to fill in": {toAsk, saved + `, "credentials": "me:secret"`,
			`{"url":"https://old.example/list","preScript":"ip_pre_pfB_New.star","credentials":"me:secret"}`},
	} {
		t.Run(name, func(t *testing.T) {
			st, _ := initialized(t)
			if errs := saveShared(t, st, "feeds/ipv4", `{"feeds": [`+feedJSON(tc.id, "F", tc.feed)+`]}`); errs != nil {
				t.Fatal(errs)
			}
			read := func() string {
				t.Helper()
				values, err := st.GetClear("feeds/ipv4")
				if err != nil {
					t.Fatal(err)
				}
				feed := items(values, "feeds")[0]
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
