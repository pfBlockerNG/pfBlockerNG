package update

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

// legacyHashLedRows is a feed's .parsed.ndjson as the parser before #4468 staged it: a '#####' banner and a generic
// element-hiding rule as Adblock rows, beside a real domain, plus one line that is no staged row at all.
var legacyHashLedRows = `["a","` + strings.Repeat("#", 120) + `"]
["a","##.ad"]
["d","example.org"]
not a staged row
`

// Scenario: an upgrade keeps the '#'-led rows an earlier parser staged (issue #4468, review of PR #4480)
// GIVEN a DNSBL feed whose .parsed.ndjson still holds the '#'-led Adblock rows the earlier parser staged, a real domain,
// and one malformed line
// WHEN the per-feed stage keeps those rows (an unchanged source is reused; a source or a forced parse that yields no
// domain is empty, so the last rows stay) and the dnsbl/* publication is built
// THEN the feed body holds the real domain, and the feed's only issue counts the malformed line alone: the '#'-led rows
// are no rows_left_out.
func TestStagedHashLedRowsFromAnEarlierParseRaiseNoRowsLeftOut(t *testing.T) {
	t.Parallel()
	banner := strings.Repeat("#", 120)
	hashOnly := banner + "\n# BBcan177 DGA feed\n" + banner + "\n"
	cases := []struct {
		name            string
		baseline, input string // the source the baseline run parses, and the source of the run under test
		change          feedstage.Change
		disposition     string
		reason          string
	}{
		{"unchanged source is reused", banner + "\nexample.org\n", banner + "\nexample.org\n",
			feedstage.Change{Verdict: feedstage.VerdictUnchanged, Force: "none"}, "unchanged", "normalized_unchanged"},
		{"changed source holds only comments", banner + "\nexample.org\n", hashOnly,
			feedstage.Change{Verdict: feedstage.VerdictChanged, Force: "none"}, "empty", ""},
		{"forced parse of a comment-only download", hashOnly, hashOnly,
			feedstage.Change{Force: "parse"}, "empty", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s := dnsblTree(t)
			srcDir := t.TempDir()
			source := filepath.Join(srcDir, "feed.txt")
			stage := &feedstage.Stage{Paths: feedstage.Paths{FeedDir: s.FeedDir},
				Fetcher: &feedfetch.Fetcher{Policy: feedfetch.Policy{LocalDirs: []string{srcDir}}}}
			feed := feedstage.Feed{ID: "dnsbl:BBC_DGA_High", Kind: "dnsbl", Name: "BBC_DGA_High", State: "enabled", Format: "auto",
				Source: "file://" + source}

			touch(t, source, c.baseline)
			if r := stage.Run(context.Background(), feed, feedstage.Change{Verdict: feedstage.VerdictChanged, Force: "none"}); r.Disposition == "failed" {
				t.Fatalf("the baseline run = %+v", r)
			}
			rows := filepath.Join(s.FeedDir, feed.Name+".parsed.ndjson")
			touch(t, rows, legacyHashLedRows) // the upgrade: the rows the earlier parser staged

			touch(t, source, c.input)
			r := stage.Run(context.Background(), feed, c.change)
			if r.Disposition != c.disposition || r.Reason != c.reason {
				t.Fatalf("the run = %+v, want disposition %q reason %q", r, c.disposition, c.reason)
			}
			if got, err := os.ReadFile(rows); err != nil || string(got) != legacyHashLedRows {
				t.Fatalf("the staged rows = %q (%v), want the earlier parse's rows kept", got, err)
			}

			got, err := s.Build(context.Background(), DNSBLInput{Settings: dnsblSettings([]any{dnsblGroup("G", "unbound", "",
				dnsblFeed(feed.Name, "enabled", "deny"))}, dnsblPolicy(nil))})
			if err != nil {
				t.Fatal(err)
			}
			if lines := bodyLines(t, s.Store, dnsbl.FeedPrefix+feed.Name); !reflect.DeepEqual(lines, []string{"example.org"}) {
				t.Errorf("dnsbl/feed-%s = %q, want [example.org]", feed.Name, lines)
			}
			want := []apply.Issue{{Resource: "feed/dnsbl:" + feed.Name, Stage: "parse", Code: "rows_left_out",
				Message: "1 rows are left out: the store cannot hold them"}}
			if !reflect.DeepEqual(got.Issues, want) {
				t.Errorf("issues = %+v, want only the malformed line %+v", got.Issues, want)
			}
		})
	}
}
