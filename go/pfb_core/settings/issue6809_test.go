package settings

import (
	"fmt"
	"reflect"
	"testing"
)

// GIVEN a feed whose address, or a mirror's, has white space around it, which the download trims
// WHEN saved, or tried without the write, THEN it is refused for what it is without the white space (issue #6809).
func TestWhiteSpaceAroundAFeedAddressHidesNothing(t *testing.T) {
	for _, space := range []string{" ", "\u00a0", `\t`} {
		for _, c := range []struct{ more, want string }{
			{`, "url": "` + space + `https://u:p@a.example/l"`, "url credentials_in_url"},
			{`, "url": "` + space + `/var/db/l.txt"`, "url local_path"},
			{aURL + `, "mirrors": [{"url": "` + space + `https://u:p@m.example/l"}]`, "mirrors[0].url credentials_in_url"},
			{aURL + `, "mirrors": [{"url": "` + space + `/var/db/l.txt"}]`, "mirrors[0].url local_path"},
			{aURL + `, "mirrors": [{"url": "https://a.example/list` + space + `"}]`, "mirrors[0].url duplicate_key"},
			{aURL + `, "mirrors": [{"url": "https://m.example/l"}, {"url": "` + space + `https://m.example/l"}]`, "mirrors[1].url duplicate_key"},
		} {
			doc := fmt.Sprintf(`{"feeds": [%s]}`, feedJSON(feedA, "A", c.more))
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
	doc := fmt.Sprintf(`{"feeds": [%s]}`, feedJSON(feedA, "A", `, "url": " https://a.example/a b\u00a0", "mirrors": [{"url": "\thttps://m.example/l "}]`))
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

// GIVEN a stored address with a login behind white space, from before this check WHEN the settings load THEN they load, as all settings would fail with it.
func TestAStoredLoginBehindASpaceStillLoads(t *testing.T) {
	stored := changes(t, fmt.Sprintf(`{"feeds/ipv4": {"feeds": [%s]}}`, feedJSON(feedA, "A", `, "url": " https://u:p@a.example/l"`)))
	if errs, _, _ := Check(sharedStore(t).schema, stored, nil); errs != nil {
		t.Errorf("refused: %v", errs)
	}
}
