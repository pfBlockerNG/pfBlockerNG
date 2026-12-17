package update

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
)

// Scenario: a feed whose '#'-led lines are a banner or a generic element-hiding rule (issue #4468)
// GIVEN a BBcan177 CSV feed with a '#####' banner and an EasyPrivacy-style Adblock feed with '###id' and '##.class' rules
// WHEN each feed is parsed as the per-feed stage parses it and the dnsbl/* publication is built
// THEN each feed body holds only its real row and no feed raises an issue (no rows_left_out).
func TestHashLedBannerAndElementHidingLinesRaiseNoRowsLeftOut(t *testing.T) {
	t.Parallel()
	banner := strings.Repeat("#", 120)
	feeds := []struct {
		name string
		abp  bool
		text string
		want []string
	}{
		{"BBC_DGA_High", false, banner + "\n# BBcan177 DGA feed\n" + banner + "\nreal-dga.example.com\n", []string{"real-dga.example.com"}},
		{"EasyPrivacy", true, "[Adblock Plus 2.0]\n! Title: EasyPrivacy\n###cxense-recs-in-article\n##.embed-responsive-trendmd\n||tracker.example.com^\n",
			[]string{"||tracker.example.com^"}},
	}
	s := dnsblTree(t)
	icann, err := feedparse.LoadICANNTLDs(filepath.Join("..", "..", "..", "src", "usr", "local", "pkg", "pfblockerng", "core", "share", "dnsbl_psl"))
	if err != nil {
		t.Fatal(err)
	}
	var settingsFeeds []map[string]any
	for _, f := range feeds {
		out, err := os.Create(filepath.Join(s.FeedDir, f.name+".parsed.ndjson"))
		if err != nil {
			t.Fatal(err)
		}
		cfg := feedparse.DNSBLConfig{ParseMode: feedparse.ParseLenient, ABPFeed: f.abp, ICANN: icann}
		if _, err := feedparse.ParseDNSBLFeed(strings.NewReader(f.text), cfg, out, feedparse.Sink{}); err != nil {
			t.Fatal(err)
		}
		if err := out.Close(); err != nil {
			t.Fatal(err)
		}
		settingsFeeds = append(settingsFeeds, dnsblFeed(f.name, "enabled", "deny"))
	}

	got, err := s.Build(context.Background(), DNSBLInput{Settings: dnsblSettings([]any{dnsblGroup("G", "unbound", "", settingsFeeds...)}, dnsblPolicy(nil))})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range feeds {
		if lines := bodyLines(t, s.Store, dnsbl.FeedPrefix+f.name); !reflect.DeepEqual(lines, f.want) {
			t.Errorf("dnsbl/feed-%s = %q, want %q", f.name, lines, f.want)
		}
	}
	if len(got.Issues) != 0 {
		t.Errorf("issues = %+v, want none", got.Issues)
	}
}
