package settings

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// A client never sees a feed's credentials, so a save that lists the feed without them keeps them (the item with the same
// key is the base of an edited item); an explicit "" or null clears them.
func TestAnEditedFeedKeepsItsCredentialsUnlessTheSaveClearsThem(t *testing.T) {
	st := open(t, t.TempDir())
	if _, err := st.Initialize(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	saved := func(revision uint64, feed string) string {
		t.Helper()
		if _, err := st.Save(t.Context(), changes(t, `{"feeds/ipv4": {"feeds": [`+feed+`]}}`)); err != nil {
			t.Fatal(err)
		}
		return jsonOf(t, st.values["feeds/ipv4"])
	}
	saved(1, feedJSON(feedA, "F", `, "url": "https://example.org/f", "credentials": "u:s3cret"`))
	v := saved(2, feedJSON(feedA, "F", `, "url": "https://example.org/g"`))
	if !strings.Contains(v, `"credentials":"u:s3cret"`) || !strings.Contains(v, "example.org/g") {
		t.Errorf("after an edit without credentials: %s, want the new url and the credentials kept", v)
	}
	if v := saved(3, feedJSON(feedA, "F", `, "url": "https://example.org/g", "credentials": ""`)); !strings.Contains(v, `"credentials":""`) {
		t.Errorf("after an explicit empty credentials: %s, want them cleared", v)
	}
	saved(4, feedJSON(feedA, "F", `, "url": "https://example.org/g", "credentials": "u:again"`))
	if v := saved(5, feedJSON(feedA, "F", `, "url": "https://example.org/g", "credentials": null`)); !strings.Contains(v, `"credentials":""`) {
		t.Errorf("after credentials null: %s, want them reset to the default", v)
	}
	if v := saved(6, feedJSON(feedB, "H", `, "url": "https://example.org/h"`)); strings.Contains(v, "s3cret") || strings.Contains(v, "again") {
		t.Errorf("a feed with another ID inherited credentials: %s", v)
	}
}

// Issue #3946: a script is a plain file name in Core's script directory: not "." or "..", no leading "-", no "/" or control
// character, the rule the Outpost's settings adapter refuses a write by, so Core's dry run accepts what the adapter takes.
func TestAScriptNameIsAPlainFileName(t *testing.T) {
	st := open(t, t.TempDir())
	names := map[string]bool{
		".": false, "..": false, "-x": false, "--": false, "a/b": false, "x\x01": false,
		"": true, "ok.sh": true, "a-b": true, " leading space": true, ".hook": true, "..x": true, ".-x": true,
	}
	for _, field := range []string{"preScript", "postScript"} {
		for name, ok := range names {
			quoted, err := json.Marshal(name)
			if err != nil {
				t.Fatal(err)
			}
			text := `{"feeds/ipv4": {"feeds": [` + feedJSON(feedA, "F", fmt.Sprintf(`, %q: %s`, field, quoted)) + `]}}`
			err = st.Validate(changes(t, text))
			switch {
			case ok && err != nil:
				t.Errorf("Validate(%s) = %v, want %s %q accepted", text, err, field, name)
			case !ok && (err == nil || !strings.Contains(err.Error(), "feeds/ipv4.feeds[0]."+field)):
				t.Errorf("Validate(%s) = %v, want %s %q refused by name", text, err, field, name)
			}
		}
	}
}

// Issue #5976: a script is a feed's, so a group that names one is refused, whichever kind it is.
func TestAGroupHasNoScript(t *testing.T) {
	st := open(t, t.TempDir())
	for _, kind := range []string{"ipv4", "ipv6", "dnsbl"} {
		for _, field := range []string{"preScript", "postScript"} {
			err := st.Validate(changes(t, fmt.Sprintf(`{"feeds/%s": {"groups": [{"name": "G", %q: ""}]}}`, kind, field)))
			if want := "feeds/" + kind + ".groups[0]." + field; err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v, want it refused", want, err)
			}
		}
	}
}
