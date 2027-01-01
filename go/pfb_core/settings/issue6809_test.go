package settings

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
)

// GIVEN a feed whose address, or a mirror's, has white space around it, which the download trims
// WHEN saved, tried without the write, or checked against the settings in force THEN it is refused for what it is without the white space (issue #6809).
func TestWhiteSpaceAroundAFeedAddressHidesNothing(t *testing.T) {
	for _, space := range []string{" ", "\u00a0", `\n`} {
		for _, c := range []struct{ more, want string }{
			{`, "url": "` + space + `https://u:p@a.example/l"`, "url credentials_in_url"},
			{`, "url": "` + space + `/var/db/l.txt"`, "url local_path"},
			{aURL + `, "mirrors": [{"url": "` + space + `https://u:p@m.example/l"}]`, "mirrors[0].url credentials_in_url"},
			{aURL + `, "mirrors": [{"url": "` + space + `/var/db/l.txt"}]`, "mirrors[0].url local_path"},
			{aURL + `, "mirrors": [{"url": "https://a.example/list` + space + `"}]`, "mirrors[0].url duplicate_key"},
			{aURL + `, "mirrors": [{"url": "https://m.example/l"}, {"url": "` + space + `https://m.example/l"}]`, "mirrors[1].url duplicate_key"},
		} {
			doc := fmt.Sprintf(`{"feeds": [%s]}`, feedJSON(feedA, "A", c.more))
			errs, _, _ := Check(Production(), changes(t, `{"feeds/ipv4": `+doc+`}`), changes(t, `{}`))
			for call, got := range map[string][]string{"Save": saveShared(t, sharedStore(t), "feeds/ipv4", doc), "Validate": dryRunShared(t, sharedStore(t), "feeds/ipv4", doc),
				"Check": refusals(t, "Check", "feeds/ipv4", &ValidationError{Fields: errs})} {
				if want := []string{"feeds[0]." + c.want}; !reflect.DeepEqual(got, want) {
					t.Errorf("%s of %s = %v, want %v", call, c.more, got, want)
				}
			}
		}
	}
}

// GIVEN addresses with white space around them WHEN saved THEN they are stored without it.
func TestAFeedAddressIsStoredWithoutWhiteSpaceAroundIt(t *testing.T) {
	st := sharedStore(t)
	doc := fmt.Sprintf(`{"feeds": [%s]}`, feedJSON(feedA, "A", `, "url": " https://a.example/a b\u00a0", "mirrors": [{"url": " https://m.example/l "}]`))
	if errs := saveShared(t, st, "feeds/ipv4", doc); errs != nil {
		t.Fatal(errs)
	}
	values, err := st.GetClear("feeds/ipv4")
	if err != nil {
		t.Fatal(err)
	}
	feed := items(values, "feeds")[0]
	if got := append(texts(feed, "mirrors", "url"), feed["url"].(string)); !reflect.DeepEqual(got, []string{"https://m.example/l", "https://a.example/a b"}) {
		t.Errorf("stored %q", got)
	}
}

// GIVEN stored addresses with a login behind white space, or that repeat another but for it, from before this check WHEN the settings load, or a change of something else is checked, THEN
// they are taken, as all settings would fail with them.
func TestAStoredLoginBehindASpaceStillLoads(t *testing.T) {
	doc := func(more string) map[string]map[string]json.RawMessage {
		return changes(t, fmt.Sprintf(`{"feeds/ipv4": {"feeds": [%s, %s]}}`, feedJSON(feedA, "A", `, "url": " https://u:p@a.example/l"`),
			feedJSON(feedB, "B", `, "url": "https://b.example/list", "mirrors": [{"url": " https://u:p@m.example/l"}, {"url": "https://b.example/list "}]`+more)))
	}
	stored := doc("")
	for name, current := range map[string]map[string]map[string]json.RawMessage{"load": nil, "check": stored} {
		if errs, _, _ := Check(Production(), doc(`, "state": "hold"`), current); errs != nil {
			t.Errorf("%s: refused: %v", name, errs)
		}
	}
}

// GIVEN a feed with a fault beside an address with white space around it WHEN it is loaded THEN the fault is named, not the white space.
func TestWhiteSpaceIsNeverTheFaultOfALoad(t *testing.T) {
	doc := changes(t, fmt.Sprintf(`{"feeds/ipv4": {"feeds": [%s]}}`, feedJSON(feedA, "", `, "url": "https://a.example/l\n"`)))
	errs, _, _ := Check(Production(), doc, nil)
	if got, want := refusals(t, "Check", "feeds/ipv4", &ValidationError{Fields: errs}), []string{"feeds[0].name required"}; !reflect.DeepEqual(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

// GIVEN feeds that are valid only without the white space around their address, which the platform stores as it was given WHEN checked against the
// settings in force THEN they are taken, and Core loads them without it.
func TestWhatACheckTakesLoadsWithoutWhiteSpace(t *testing.T) {
	for more, want := range map[string]string{
		`, "url": " https://a.example/l\u00a0", "credentials": "u:p"`: "https://a.example/l",
		`, "typed": true, "text": "192.0.2.1", "url": " "`:            "",
	} {
		doc := changes(t, fmt.Sprintf(`{"feeds/ipv4": {"feeds": [%s]}}`, feedJSON(feedA, "A", more)))
		for name, current := range map[string]map[string]map[string]json.RawMessage{"load": nil, "check": changes(t, `{}`)} {
			errs, _, values := Check(Production(), doc, current)
			if errs != nil {
				t.Errorf("%s of %s: refused: %v", name, more, errs)
			} else if got := items(values["feeds/ipv4"], "feeds")[0]["url"]; got != want {
				t.Errorf("%s of %s: url = %q, want %q", name, more, got, want)
			}
		}
	}
}
