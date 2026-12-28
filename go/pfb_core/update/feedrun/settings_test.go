package feedrun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// A type Run does not know is a settings failure that touches nothing.
func TestUnknownKindIsRefused(t *testing.T) {
	for _, kind := range []string{"ipv5", ""} {
		stage, feed := testStage(t), typedFeed("203.0.113.21\n")
		feed.Kind = kind
		if got := stage.Run(t.Context(), &feed, Job{Ask: Anew}); got.Outcome != "failed" || got.Stage != "settings" || got.Reason != "feed_kind_invalid" {
			t.Errorf("Run(kind %q) = %+v, want a settings failure", kind, got)
		}
		if entries, _ := os.ReadDir(stage.Dirs["ipv4"]); len(entries) != 0 {
			t.Errorf("Run(kind %q) left %d files in the feed folder", kind, len(entries))
		}
	}
}

// Scenario: a parse setting changes while the source does not.
// Given a feed published from an unchanged source, when a setting the parse reads changes (Suppression, the DNSBL IP switch, the parse mode, the PSL's ICANN TLDs, the format), then the next run parses
// the download again with it instead of reusing the list, and the run after that reuses the new list.
func TestParseSettingsReachTheReuseRecord(t *testing.T) {
	otherICANN := icannOf(t, "com", "org") // the ICANN row's set, in place of each run's icannOf(t, "com")
	for _, tc := range []struct {
		name, kind, source string
		change             func(*Stage, *feedset.List)
	}{
		{"suppression of addresses", "ipv4", "198.51.0.0/16\n10.1.2.3\n", func(s *Stage, _ *feedset.List) { s.ReservedFilter = true }},
		{"suppression", "dnsbl", "a.example\n", func(s *Stage, _ *feedset.List) { s.ReservedFilter = true }},
		{"the DNSBL IP switch", "dnsbl", "a.example\n198.51.100.1\n", func(s *Stage, _ *feedset.List) { s.DNSBLIP = true }},
		{"parse mode", "dnsbl", "a.example\n", func(s *Stage, _ *feedset.List) { s.ParseMode = feedparse.ParseLenient }},
		{"the ICANN TLDs", "dnsbl", "a.example\n", func(s *Stage, _ *feedset.List) { s.ICANN = otherICANN }},
		{"the format", "ipv4", "198.51.100.1\n", func(_ *Stage, f *feedset.List) { f.Format = "regex" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stage, _, source := localStage(t)
			stage.ICANN = icannOf(t, "com") // a set the ICANN row replaces with another
			feed := testFeed(tc.kind, "enabled", "auto", "file://"+source)
			writeFile(t, source, tc.source)
			if got := runs(stage, feed, "none"); got.Outcome != "changed" {
				t.Fatalf("the first run = %+v", got)
			}
			if got := runs(stage, feed, "none"); got.Outcome != "unchanged" {
				t.Fatalf("the run with the same settings = %+v, want unchanged", got)
			}
			tc.change(stage, &feed)
			if got := runs(stage, feed, "none"); got.Outcome != "reparsed" {
				t.Fatalf("the run after the setting changed = %+v, want reparsed", got)
			}
			if got := runs(stage, feed, "none"); got.Outcome != "unchanged" {
				t.Fatalf("the next run = %+v, want unchanged", got)
			}
		})
	}
}

// icannOf is the ICANN TLD set of a PSL whose ICANN section holds the rules given.
func icannOf(t *testing.T, rules ...string) *feedparse.ICANNTLDs {
	t.Helper()
	psl := filepath.Join(t.TempDir(), "dnsbl_psl")
	text := "// ===BEGIN ICANN DOMAINS===\n" + strings.Join(rules, "\n") + "\n// ===END ICANN DOMAINS===\n"
	if err := os.WriteFile(psl, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	icann, err := feedparse.LoadICANNTLDs(psl)
	if err != nil {
		t.Fatal(err)
	}
	return icann
}
