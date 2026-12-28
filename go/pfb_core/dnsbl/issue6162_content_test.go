package dnsbl_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// GIVEN a Custom Source of domains, one of TLDs and one of regular expressions WHEN the set is published
// THEN the manifest names the content of the last two alone, the set returned has it too, and the patterns keep their order.
func TestTheManifestNamesTheContentOfASource(t *testing.T) {
	store := resources.Open(filepath.Join(t.TempDir(), "store"))
	patterns := []string{"000001 ^z", "000002 ^a # b", "000010 ^a"}
	res, err := dnsbl.Publish(store, dnsbl.Set{BuiltinLogFlag: "1", Feeds: []dnsbl.Feed{
		{Name: "Domains", Group: "G", LogFlag: "1", Provenance: "user", Rows: []string{"a.example"}},
		{Name: "TLDs", Group: "G", LogFlag: "1", Provenance: "user", Content: "tlds", Rows: []string{"xyz"}},
		{Name: "Patterns", Group: "G", LogFlag: "1", Provenance: "user", Content: "regex", Rows: slices.Clone(patterns)}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range body(t, store, dnsbl.ManifestID) {
		for name, want := range map[string]string{"Domains": "", "TLDs": `"content":"tlds"`, "Patterns": `"content":"regex"`} {
			if strings.Contains(line, `"feed":"`+name+`"`) && (strings.Contains(line, `"content"`) != (want != "") || !strings.Contains(line, want)) {
				t.Errorf("the row of %s = %s, want %q in it", name, line, want)
			}
		}
	}
	if f := res.Set.Feeds[2]; f.Content != "regex" || !slices.Equal(f.Rows, patterns) {
		t.Errorf("the set returned = %+v, want the content and the patterns in order", f)
	}
}

// GIVEN the staged rows of a feed WHEN they are read THEN the content that their tags name is told, "" for domains and rules.
func TestReadStagedTellsTheContent(t *testing.T) {
	for staged, want := range map[string]string{`["tlds","xyz"]`: "tlds", `["regex","000001 ^a"]`: "regex", `["d","a.example"]`: "", `["a","||a.example^"]`: "", "": ""} {
		rows, content, invalid, err := dnsbl.ReadStaged(strings.NewReader(staged + "\n"))
		if err != nil || invalid != 0 || content != want || len(rows) != strings.Count(staged, "[") {
			t.Errorf("%s: rows %q of %q, %d invalid, %v; want %q", staged, rows, content, invalid, err, want)
		}
	}
}
