package settings

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
)

// GIVEN shared feeds with and without mirrors
// WHEN saved and read back THEN mirrors keep their order, a feed without mirrors saves and reads as before, and invalid,
// duplicate, credentialed, or typed mirrors are refused (#6713).
func TestFeedMirrorsSaveReadAndRefusals(t *testing.T) {
	for _, projection := range []string{"feeds/ipv4", "feeds/ipv6", "feeds/dnsbl"} {
		t.Run(projection+" save and read", func(t *testing.T) {
			st := sharedStore(t)
			doc := fmt.Sprintf(`{"feeds": [%s, %s]}`,
				feedJSON(feedA, "A", aURL+`, "mirrors": [{"url": "https://m2.example/list"}, {"url": "https://m1.example/list"}]`),
				feedJSON(feedB, "B", `, "url": "https://b.example/list"`))
			if errs := saveShared(t, st, projection, doc); errs != nil {
				t.Fatalf("Save = %v, want none", errs)
			}
			values, err := st.GetClear(projection)
			if err != nil {
				t.Fatal(err)
			}
			feeds := items(values, "feeds")
			if got, want := texts(feeds[0], "mirrors", "url"), []string{"https://m2.example/list", "https://m1.example/list"}; !reflect.DeepEqual(got, want) {
				t.Errorf("A mirrors = %v, want %v in saved order", got, want)
			}
			if got := texts(feeds[1], "mirrors", "url"); len(got) != 0 {
				t.Errorf("B without mirrors = %v, want empty", got)
			}
		})
	}

	feed := func(more string) string { return fmt.Sprintf(`{"feeds": [%s]}`, feedJSON(feedA, "A", more)) }
	for _, tc := range []struct {
		name, value, want string
	}{
		{"empty mirror", feed(aURL + `, "mirrors": [{"url": ""}]`), "feeds[0].mirrors[0].url required"},
		{"duplicate mirror", feed(aURL + `, "mirrors": [{"url": "https://m.example/l"}, {"url": "https://m.example/l"}]`), "feeds[0].mirrors[1].url duplicate_key"},
		{"mirror repeats url", feed(aURL + `, "mirrors": [{"url": "https://a.example/list"}]`), "feeds[0].mirrors[0].url duplicate_key"},
		{"mirror with userinfo", feed(aURL + `, "mirrors": [{"url": "https://u:p@m.example/l"}]`), "feeds[0].mirrors[0].url credentials_in_url"},
		{"mirror with bare local path", feed(aURL + `, "mirrors": [{"url": "/var/db/pfblockerng/m.txt"}]`), "feeds[0].mirrors[0].url local_path"},
		{"mirror with disallowed char", feed(aURL + `, "mirrors": [{"url": "https://m.example/<x>"}]`), "feeds[0].mirrors[0].url pattern_mismatch"},
		{"mirrors with login", feed(aURL + `, "credentials": "u:p", "mirrors": [{"url": "https://m.example/l"}]`), "feeds[0].mirrors mirrors_with_credentials"},
		{"mirrors with credential set", feed(aURL + `, "credential": "acme", "mirrors": [{"url": "https://m.example/l"}]`), "feeds[0].mirrors mirrors_with_credentials"},
		{"mirrors on typed feed", feed(`, "typed": true, "text": "192.0.2.1", "mirrors": [{"url": "https://m.example/l"}]`), "feeds[0].mirrors not_of_a_typed_feed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := saveShared(t, sharedStore(t), "feeds/ipv4", tc.value); !reflect.DeepEqual(got, []string{tc.want}) {
				t.Errorf("refusals = %v, want [%s]", got, tc.want)
			}
		})
	}
}

// GIVEN a catalog feed with mirrors
// WHEN Core reads settings with that catalog THEN the catalog feed gets the catalog's mirrors (or clears stale ones),
// while a variant and a feed with _API_KEY_ keep their own (#6713).
func TestCatalogFeedFollowsMirrors(t *testing.T) {
	const (
		withMirrors = "44444444-4444-4444-8444-444444444444"
		noMirrors   = "55555555-5555-4555-8555-555555555555"
		apiKeyFeed  = "66666666-6666-4666-8666-666666666666"
	)
	catalog := feedbundle.Catalog{Feeds: map[string]map[string]feedbundle.Source{
		"ipv4": {
			withMirrors: {URL: "https://new.example/list", Mirrors: []string{"https://m1.example/list", "https://m2.example/list"}},
			noMirrors:   {URL: "https://plain.example/list"},
			apiKeyFeed:  {URL: "https://keyed.example/?k=_API_KEY_"},
		},
	}}
	st := sharedStore(t)
	doc := fmt.Sprintf(`{"feeds": [%s, %s, %s, %s]}`,
		feedJSON(withMirrors, "A", `, "url": "https://old.example/list"`),
		feedJSON(noMirrors, "B", `, "url": "https://old.example/b", "mirrors": [{"url": "https://stale.example/b"}]`),
		feedJSON(feedA, "Variant", `, "catalogFeed": "`+withMirrors+`", "url": "https://own.example/list", "mirrors": [{"url": "https://own-m.example/list"}]`),
		feedJSON(apiKeyFeed, "Keyed", `, "url": "https://keyed.example/?k=abc", "mirrors": [{"url": "https://keyed-m.example/?k=abc"}]`))
	if errs := saveShared(t, st, "feeds/ipv4", doc); errs != nil {
		t.Fatal(errs)
	}
	st.UseCatalog(catalog)
	values, err := st.GetClear("feeds/ipv4")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, f := range items(values, "feeds") {
		got[f["name"].(string)] = texts(f, "mirrors", "url")
	}
	want := map[string][]string{
		"A":       {"https://m1.example/list", "https://m2.example/list"},
		"B":       nil,
		"Variant": {"https://own-m.example/list"},
		"Keyed":   {"https://keyed-m.example/?k=abc"},
	}
	for name, w := range want {
		if !reflect.DeepEqual(got[name], w) {
			t.Errorf("%s mirrors = %v, want %v", name, got[name], w)
		}
	}
}
