package settings

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// GIVEN a feed whose address, or a mirror's, has white space around it, which the download trims
// WHEN saved, or tried without the write, THEN it is refused for what it is without the white space; a check against the settings in force, which cannot
// trim what its caller stores, refuses the white space (issue #6809).
func TestWhiteSpaceAroundAFeedAddressHidesNothing(t *testing.T) {
	for _, space := range []string{" ", "\u00a0"} {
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
			field, _, _ := strings.Cut(c.want, " ")
			if got, want := refusals(t, "Check", "feeds/ipv4", &ValidationError{Fields: errs}), []string{"feeds[0]." + field + " pattern_mismatch"}; !reflect.DeepEqual(got, want) {
				t.Errorf("Check of %s = %v, want %v", c.more, got, want)
			}
			for call, got := range map[string][]string{"Save": saveShared(t, sharedStore(t), "feeds/ipv4", doc), "Validate": dryRunShared(t, sharedStore(t), "feeds/ipv4", doc)} {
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

// GIVEN stored addresses with a login behind white space, from before this check WHEN the settings load, or a change of something else is checked, THEN
// they are taken, as all settings would fail with them.
func TestAStoredLoginBehindASpaceStillLoads(t *testing.T) {
	doc := func(more string) map[string]map[string]json.RawMessage {
		return changes(t, fmt.Sprintf(`{"feeds/ipv4": {"feeds": [%s, %s]}}`, feedJSON(feedA, "A", `, "url": " https://u:p@a.example/l"`),
			feedJSON(feedB, "B", `, "url": "https://b.example/list", "mirrors": [{"url": " https://u:p@m.example/l"}]`+more)))
	}
	stored := doc("")
	for name, current := range map[string]map[string]map[string]json.RawMessage{"load": nil, "check": stored} {
		if errs, _, _ := Check(Production(), doc(`, "state": "hold"`), current); errs != nil {
			t.Errorf("%s: refused: %v", name, errs)
		}
	}
}

// GIVEN feeds that are valid only without the white space around their address WHEN checked against the settings in force THEN they are refused, as
// Core would not load them.
func TestACheckTakesNoAddressThatOnlyTrimmingMakesValid(t *testing.T) {
	for _, more := range []string{`, "url": " https://a.example/l", "credentials": "u:p"`, `, "typed": true, "text": "192.0.2.1", "url": " "`} {
		doc := changes(t, fmt.Sprintf(`{"feeds/ipv4": {"feeds": [%s]}}`, feedJSON(feedA, "A", more)))
		if errs, _, _ := Check(Production(), doc, changes(t, `{}`)); errs == nil {
			t.Errorf("%s is taken", more)
		}
	}
}
