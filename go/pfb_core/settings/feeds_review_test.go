package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Issue #3937 (CodeRabbit on PR #3942): a header names one file in its type's directory, so it is unique across every
// group of the projection, not only within its group.
func TestAFeedHeaderIsUniqueAcrossTheGroupsOfAType(t *testing.T) {
	st := open(t, t.TempDir())
	distinct := `{"feeds/dnsbl": {"groups": [{"name": "A", "entries": [{"header": "F", "state": "disabled"}]}, {"name": "B", "entries": [{"header": "G", "state": "disabled"}]}]}}`
	if err := st.Validate(changes(t, distinct)); err != nil {
		t.Fatalf("Validate refused distinct headers: %v", err)
	}
	repeated := strings.Replace(distinct, `"G"`, `"F"`, 1)
	err := st.Validate(changes(t, repeated))
	if err == nil || !strings.Contains(err.Error(), "feeds/dnsbl.groups[1].entries[0].header") {
		t.Fatalf("Validate(%s) = %v, want the second group's header refused", repeated, err)
	}
}

// A client never sees a feed's credentials, so a save that lists the feed without them keeps them (the item with the same
// key is the base of an edited item); an explicit "" or null clears them.
func TestAnEditedFeedKeepsItsCredentialsUnlessTheSaveClearsThem(t *testing.T) {
	st := open(t, t.TempDir())
	if _, err := st.Initialize(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	saved := func(revision uint64, feed string) string {
		t.Helper()
		if _, err := st.Save(t.Context(), changes(t, `{"feeds/ipv4": {"groups": [{"name": "G", "entries": [`+feed+`]}]}}`)); err != nil {
			t.Fatal(err)
		}
		return jsonOf(t, st.values["feeds/ipv4"])
	}
	saved(1, `{"header": "F", "url": "https://example.org/f", "credentials": "u:s3cret"}`)
	if v := saved(2, `{"header": "F", "url": "https://example.org/g"}`); !strings.Contains(v, `"credentials":"u:s3cret"`) || !strings.Contains(v, "example.org/g") {
		t.Errorf("after an edit without credentials: %s, want the new url and the credentials kept", v)
	}
	if v := saved(3, `{"header": "F", "url": "https://example.org/g", "credentials": ""}`); !strings.Contains(v, `"credentials":""`) {
		t.Errorf("after an explicit empty credentials: %s, want them cleared", v)
	}
	saved(4, `{"header": "F", "url": "https://example.org/g", "credentials": "u:again"}`)
	if v := saved(5, `{"header": "F", "url": "https://example.org/g", "credentials": null}`); !strings.Contains(v, `"credentials":""`) {
		t.Errorf("after credentials null: %s, want them reset to the default", v)
	}
	if v := saved(6, `{"header": "H", "url": "https://example.org/h"}`); strings.Contains(v, "s3cret") || strings.Contains(v, "again") {
		t.Errorf("a feed under another header inherited credentials: %s", v)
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
			text := fmt.Sprintf(`{"feeds/ipv4": {"groups": [{"name": "G", "entries": [{"header": "F", "state": "disabled", %q: %s}]}]}}`, field, quoted)
			err = st.Validate(changes(t, text))
			switch {
			case ok && err != nil:
				t.Errorf("Validate(%s) = %v, want %s %q accepted", text, err, field, name)
			case !ok && (err == nil || !strings.Contains(err.Error(), "feeds/ipv4.groups[0].entries[0]."+field)):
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

// Scenario (#5179): a group's own entries are the feed "<group>_custom" of its type, so no change gives a feed that header beside them,
// whichever of the two it adds. A pair stored before still loads and stands in no save's way.
func TestNoFeedTakesTheHeaderOfAGroupsOwnEntries(t *testing.T) {
	group := func(name, custom, header string) string {
		return fmt.Sprintf(`{"name": %q, "customList": %q, "entries": [{"header": %q, "url": "https://a.example/l"}]}`, name, custom, header)
	}
	groups := func(kind string, list ...string) string {
		return `{"feeds/` + kind + `": {"groups": [` + strings.Join(list, ", ") + `]}}`
	}
	const own = "192.0.2.1"
	for _, c := range []struct{ why, stored, change, field, group string }{
		{"the group's own feed", `{}`, groups("ipv4", group("A", own, "A_custom")), "feeds/ipv4.groups[0].entries[0].header", "A"},
		{"a feed of a group before", `{}`, groups("ipv6", group("B", "", "A_custom"), group("A", own, "x")), "feeds/ipv6.groups[0].entries[0].header", "A"},
		{"a feed of a group after", `{}`, groups("dnsbl", group("A", own, "x"), group("B", "", "A_custom")), "feeds/dnsbl.groups[1].entries[0].header", "A"},
		{"a group without own entries", `{}`, groups("ipv4", group("A", "", "A_custom")), "", ""},
		{"another name", `{}`, groups("ipv4", group("A", own, "a_custom")), "", ""},
		{"another type's group", `{}`, strings.TrimSuffix(groups("ipv4", group("A", own, "x")), "}") + "," + groups("ipv6", group("B", "", "A_custom"))[1:], "", ""},
		{"own entries added beside the feed", groups("ipv4", group("A", "", "A_custom")), groups("ipv4", group("A", own, "A_custom")),
			"feeds/ipv4.groups[0].entries[0].header", "A"},
		{"a stored pair, with another edit", groups("ipv4", group("A", own, "A_custom")), groups("ipv4", group("A", own+"\n192.0.2.2", "A_custom"), group("B", own, "y")), "", ""},
		{"a stored pair, and another projection", groups("ipv4", group("A", own, "A_custom")), `{"dns": {"replyLogging": false}}`, "", ""},
		{"a stored pair's header under another group's own entries", groups("ipv4", group("A", own, "A_custom"), group("B", own, "y")),
			groups("ipv4", group("C", own, "A_custom"), group("A", own, "y")), "feeds/ipv4.groups[0].entries[0].header", "A"},
		{"a new pair beside a stored one", groups("ipv4", group("A", own, "A_custom")), groups("ipv4", group("A", own, "A_custom"), group("B", own, "B_custom")),
			"feeds/ipv4.groups[1].entries[0].header", "B"},
	} {
		dir := t.TempDir()
		st := open(t, dir)
		if _, err := st.Initialize(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
		stored, errs := readStored(t, c.stored)
		if errs != nil {
			t.Fatalf("%s: a load refuses the stored settings: %v", c.why, errs)
		}
		stores(t, st, stored)
		dry := st.Validate(changes(t, c.change))
		_, saved := st.Save(t.Context(), changes(t, c.change))
		for how, err := range map[string]error{"dry run": dry, "save": saved} {
			var invalid *ValidationError
			switch {
			case c.field == "" && err != nil:
				t.Errorf("%s: the %s answers %v, want it taken", c.why, how, err)
			case c.field == "":
			case !errors.As(err, &invalid) || len(invalid.Fields) != 1 || invalid.Fields[0].Field != c.field ||
				invalid.Fields[0].Code != "custom_list_header" || invalid.Fields[0].Params["group"] != c.group:
				t.Errorf("%s: the %s answers %v, want %s refused for the group %s", c.why, how, err, c.field, c.group)
			}
		}
	}
}

// readStored is what a load makes of document.
func readStored(t *testing.T, document string) (map[string]map[string]any, []FieldError) {
	t.Helper()
	errs, _, values := Check(Production(), changes(t, document), nil)
	return values, errs
}
