package feedrun

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

func contentFeed(content, text string) feedset.List {
	return feedset.List{Kind: "dnsbl", Stem: "mine", Name: "Mine", Origin: feedset.Typed, State: "enabled", Content: content, Text: text, Denies: true}
}

// rowsOf is the content and the rows that are staged.
func rowsOf(t *testing.T, s *Stage) string {
	t.Helper()
	f, err := os.Open(filepath.Join(s.Dirs["dnsbl"], "mine.parsed.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, content, invalid, err := dnsbl.ReadStaged(f)
	if err != nil || invalid != 0 {
		t.Fatalf("%d invalid rows, %v", invalid, err)
	}
	return content + ":" + strings.Join(rows, "|")
}

// GIVEN a Custom Source of TLDs or of regular expressions (issue #6162) WHEN it is parsed THEN its rows are its TLDs, or its lines numbered so that the
// sorted body keeps their order, whatever the settings of the DNSBL parser; the DNSBL has no addresses of it.
func TestTheRowsOfASourceOfAnotherContent(t *testing.T) {
	for _, c := range []struct{ content, text, rows string }{
		{"tlds", "# spam\nxyz # all\n.LAN\nco.uk\n192.0.2.1\n", "tlds:xyz|lan|co.uk"},
		{"regex", "^z\\. # Last\n\n# off\n/^a/\n||x^\n[Adblock Plus 2.0]\n\"é\"\n", `regex:000001 ^z\. # Last|000002 /^a/|000003 \|\|x^|000004 [Adblock Plus 2.0]|000005 "é"`},
	} {
		c.rows = strings.ReplaceAll(c.rows, `\|`, "|")
		s := testStage(t)
		s.DNSBLIP, s.ReservedFilter = true, true
		if got := runs(s, contentFeed(c.content, c.text), "none"); got.Outcome != Changed {
			t.Fatalf("%s: %+v, want changed", c.content, got)
		}
		if got := rowsOf(t, s); got != c.rows {
			t.Errorf("%s: rows %q, want %q", c.content, got, c.rows)
		}
		for _, name := range []string{"mine.parsed.v4.ip", "mine.parsed.v6.ip"} {
			if got := readFile(t, filepath.Join(s.Dirs["dnsbl"], name)); got != "" {
				t.Errorf("%s: %s = %q, want it empty", c.content, name, got)
			}
		}
		if got := runs(s, contentFeed(c.content, c.text), "none"); got.Outcome != Unchanged {
			t.Errorf("%s: the next run = %+v, want unchanged", c.content, got)
		}
	}
}

// GIVEN a source with rows WHEN every line is taken out of it, or its content changes with the same text THEN its rows follow.
func TestTheRowsFollowTheTextAndTheContent(t *testing.T) {
	s := testStage(t)
	for _, c := range []struct{ content, text, rows string }{
		{"regex", "xyz\n", "regex:000001 xyz"}, {"tlds", "xyz\n", "tlds:xyz"}, {"tlds", "# xyz\n", ":"}, {"regex", "xyz\n", "regex:000001 xyz"}, {"regex", "", ":"},
	} {
		if got := runs(s, contentFeed(c.content, c.text), "none"); got.Outcome == Failed || got.Outcome == Unchanged || got.Outcome == Empty {
			t.Errorf("%s %q: %+v, want its rows made", c.content, c.text, got)
		}
		if got := rowsOf(t, s); got != c.rows {
			t.Errorf("%s %q: rows %q, want %q", c.content, c.text, got, c.rows)
		}
	}
}

// GIVEN more patterns than a feed may have WHEN a source of regular expressions has them THEN all are there: the Regex List has no such cap.
func TestASourceOfRegularExpressionsHasNoCapOfAFeed(t *testing.T) {
	var text strings.Builder
	for n := range 5000 {
		fmt.Fprintf(&text, "^ads%d\\.\n", n)
	}
	s := testStage(t)
	if got := runs(s, contentFeed("regex", text.String()), "none"); got.Outcome != Changed {
		t.Fatalf("%+v, want changed", got)
	}
	if n := strings.Count(rowsOf(t, s), "|") + 1; n != 5000 {
		t.Errorf("%d rows, want 5000", n)
	}
}

// GIVEN a source with a pre-script WHEN it is parsed THEN the rows are those of what the script leaves.
func TestAPreScriptOfASourceOfTLDs(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "dnsbl_pre_one.sh"), []byte("#!/bin/sh\necho top > \"$1\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := testStage(t)
	s.ScriptDirs = []string{dir}
	feed := contentFeed("tlds", "xyz\n")
	feed.PreScript = "dnsbl_pre_one.sh"
	if got := runs(s, feed, "none"); got.Outcome != Changed {
		t.Fatalf("%+v, want changed", got)
	}
	if got := rowsOf(t, s); got != "tlds:top" {
		t.Errorf("rows %q, want tlds:top", got)
	}
}

// GIVEN a source with rows WHEN its content changes and its script leaves no line that can be used, or fails THEN the last rows stay, as what they were.
func TestTheLastRowsKeepTheirContent(t *testing.T) {
	dir := t.TempDir()
	for name, script := range map[string]string{"none": `echo "a/b" > "$1"`, "fails": "exit 1"} {
		if err := os.WriteFile(filepath.Join(dir, "dnsbl_pre_"+name+".sh"), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	s := testStage(t)
	s.ScriptDirs = []string{dir}
	if got := runs(s, contentFeed("regex", "^ads\n"), "none"); got.Outcome != Changed {
		t.Fatalf("%+v, want changed", got)
	}
	for script, reason := range map[string]string{"none": "no_usable_entry", "fails": "script_failed"} {
		feed := contentFeed("tlds", "xyz\n")
		feed.PreScript = "dnsbl_pre_" + script + ".sh"
		if got := runs(s, feed, "none"); got.Outcome != Failed || got.Reason != reason {
			t.Errorf("%s: %+v, want %s", script, got, reason)
		}
		if got := rowsOf(t, s); got != "regex:000001 ^ads" {
			t.Errorf("%s: rows %q, want those of before", script, got)
		}
	}
}
