package feedfetch_test

// What the corpus cannot say about Fetcher.Whois: it is Core's own, so there is no shell to hold it to.

import (
	"context"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

func TestWhoisBudgetReadsTheOverrideAsTheShellDoes(t *testing.T) {
	const def = 1800 * time.Second
	for override, want := range map[string]time.Duration{
		"":                     def,
		"abc":                  def,
		"0":                    def,
		"000":                  def,
		"+5":                   def,
		"-5":                   def,
		" 5":                   def,
		"5 ":                   def,
		"1e3":                  def,
		"５":                    def, // fullwidth digit: not 0-9
		"99999999999999999999": def, // beyond the integer range
		"1":                    time.Second,
		"007":                  7 * time.Second,
		"12":                   12 * time.Second,
		"9223372036854775808":  def,                          // one past the largest integer dash's [ -gt ] reads
		"9223372036854775807":  time.Duration(math.MaxInt64), // the largest it reads: longer than any batch, capped not wrapped
	} {
		if got := feedfetch.WhoisBudget(override); got != want {
			t.Errorf("WhoisBudget(%q) = %v, want %v", override, got, want)
		}
	}
}

// whoisFixture is a Fetcher whose lookup answers one address per family for any name.
func whoisFixture(t *testing.T) (*feedfetch.Fetcher, feedfetch.Feed, string) {
	t.Helper()
	dir := t.TempDir()
	f := &feedfetch.Fetcher{
		ASNDB: filepath.Join(t.TempDir(), "asn.mmdb"),
		Lookup: func(_ context.Context, network, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.5"), netip.MustParseAddr("2001:db8::5")}, nil
		},
	}
	return f, feedfetch.Feed{Dir: dir, Name: "CorpusList"}, filepath.Join(dir, "CorpusList.orig")
}

func TestWhoisCancelledRunKeepsThePublishedCopyAndLeavesNoMarker(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	if err := os.WriteFile(orig, []byte("198.51.100.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	f.Lookup = func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
		cancel() // Core shutting down mid-lookup
		return nil, ctx.Err()
	}
	res := f.Whois(ctx, feed, feedfetch.WhoisRequest{List: "a.example,b.example"})
	if res.Reason == "" {
		t.Error("a cancelled run reports no reason")
	}
	if res.Found || res.Failed {
		t.Errorf("cancelled run reports Found=%v Failed=%v, want neither", res.Found, res.Failed)
	}
	if got, _ := os.ReadFile(orig); string(got) != "198.51.100.7\n" {
		t.Errorf("published copy = %q, want it untouched", got)
	}
	if entries, _ := os.ReadDir(feed.Dir); len(entries) != 1 {
		t.Errorf("feed directory holds %d files, want only the published copy", len(entries))
	}
}

func TestWhoisRefusesAFeedNameThatIsNotAWord(t *testing.T) {
	f, feed, _ := whoisFixture(t)
	for _, name := range []string{"", "../escape", "a/b", "a b", "a.b"} {
		feed.Name = name
		if res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "a.example"}); res.Reason == "" {
			t.Errorf("feed name %q accepted", name)
		}
	}
	if entries, _ := os.ReadDir(filepath.Dir(feed.Dir)); len(entries) != 2 { // the feed and asn.mmdb directories only
		t.Errorf("a refused name left files behind: %v", entries)
	}
	if entries, _ := os.ReadDir(feed.Dir); len(entries) != 0 {
		t.Errorf("a refused name left files in the feed directory: %v", entries)
	}
}

func TestWhoisWithoutADownloadHookLeavesASNDBMissing(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	if err := os.WriteFile(orig, []byte("198.51.100.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500"})
	want := []string{"Database ASN [ asn.mmdb ] not found. Enter the token of the ASN provider on the IP page."}
	if !reflect.DeepEqual(res.ErrorLog, want) {
		t.Errorf("error log = %q, want %q", res.ErrorLog, want)
	}
	if strings.Contains(res.Log, "Downloading") {
		t.Errorf("a download was announced with no hook:\n%s", res.Log)
	}
	if !res.Failed || res.Found {
		t.Errorf("Failed=%v Found=%v, want the entry failed and nothing found", res.Failed, res.Found)
	}
	if got, _ := os.ReadFile(orig); string(got) != "198.51.100.7\n" {
		t.Errorf("published copy = %q, want the previous one", got)
	}
}

func TestWhoisKeepsOnlyTheRequestedFamilyWhateverTheLookupReturns(t *testing.T) {
	for _, tc := range []struct {
		ipv6 bool
		want string
	}{
		{false, "### Domain: a.example ###\n203.0.113.5\n"},
		{true, "### Domain: a.example ###\n2001:db8::5\n"},
	} {
		f, feed, orig := whoisFixture(t)
		res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "a.example", IPv6: tc.ipv6})
		if got, _ := os.ReadFile(orig); string(got) != tc.want || !res.Found {
			t.Errorf("ipv6=%v: published %q (found %v), want %q", tc.ipv6, got, res.Found, tc.want)
		}
	}
}

func TestWhoisWithNoBudgetBoundsEachLookupAtThirtySeconds(t *testing.T) {
	f, feed, _ := whoisFixture(t)
	bound := -1
	f.Lookup = func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
		if deadline, ok := ctx.Deadline(); ok {
			bound = int(math.Round(time.Until(deadline).Seconds()))
		}
		return nil, context.DeadlineExceeded
	}
	f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "a.example"})
	if bound != 30 {
		t.Errorf("lookup bounded at %d s, want 30", bound)
	}
}

// The default resolver on an IP literal: host(1) finds no A or AAAA record for one, so the entry fails and the previous
// copy stays - in both families, with no network involved. (Go answers the literal as an IPv4-mapped IPv6 address, which
// the IPv4 filter drops, and refuses it outright for AAAA.)
func TestWhoisWithTheDefaultResolverFailsAnIPLiteral(t *testing.T) {
	for _, ipv6 := range []bool{false, true} {
		f, feed, orig := whoisFixture(t)
		f.Lookup = nil
		if err := os.WriteFile(orig, []byte("198.51.100.7\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "192.0.2.1", IPv6: ipv6})
		if res.Found || !res.Failed {
			t.Errorf("ipv6=%v: Found=%v Failed=%v, want the entry failed and nothing found", ipv6, res.Found, res.Failed)
		}
		if got, _ := os.ReadFile(orig); string(got) != "198.51.100.7\n" {
			t.Errorf("ipv6=%v: published copy = %q, want the previous one", ipv6, got)
		}
	}
}

type batchKey struct{}

// The first-use download runs under the batch's context: Core shutting down reaches it.
func TestWhoisRunsTheFirstUseDownloadUnderTheBatchContext(t *testing.T) {
	f, feed, _ := whoisFixture(t)
	var got any
	f.EnsureASN = func(ctx context.Context) { got = ctx.Value(batchKey{}) }
	ctx := context.WithValue(context.Background(), batchKey{}, "batch")
	f.Whois(ctx, feed, feedfetch.WhoisRequest{List: "AS64500"})
	if got != "batch" {
		t.Errorf("the download's context carries %v, want the batch's", got)
	}
}

// A lookup in flight ends when the batch is cancelled, not only at its own deadline.
func TestWhoisCancelsALookupInFlightWithTheBatch(t *testing.T) {
	f, feed, _ := whoisFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	ended := false
	f.Lookup = func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
		cancel()
		select {
		case <-ctx.Done():
			ended = true
		case <-time.After(2 * time.Second):
		}
		return nil, ctx.Err()
	}
	f.Whois(ctx, feed, feedfetch.WhoisRequest{List: "a.example"})
	if !ended {
		t.Error("the lookup's context outlived the cancelled batch")
	}
}

// asn.mmdb is a regular file or it is missing: a directory of that name sends the entry down the missing path.
func TestWhoisTreatsADirectoryAsAMissingASNDB(t *testing.T) {
	f, feed, _ := whoisFixture(t)
	if err := os.Mkdir(f.ASNDB, 0o700); err != nil {
		t.Fatal(err)
	}
	downloads := 0
	f.EnsureASN = func(context.Context) { downloads++ }
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500"})
	want := []string{"Database ASN [ asn.mmdb ] not found. Enter the token of the ASN provider on the IP page."}
	if downloads != 1 || !reflect.DeepEqual(res.ErrorLog, want) || !res.Failed || res.Found {
		t.Errorf("downloads=%d error log=%q Failed=%v Found=%v, want one download, the missing-database error, the entry failed",
			downloads, res.ErrorLog, res.Failed, res.Found)
	}
}

// Scenario (issue #4473): an AS that asn.mmdb knows has no network of the list's family.
// Given an IPv6 list of one AS whose asn.mmdb rows are all IPv4, and the network a previous run published, when the batch
// runs, then the AS publishes an empty list for the family: the entry resolved, nothing failed, no ".fail" marker is left
// and the previous network is gone, as the AS no longer holds it.
func TestWhoisPublishesAnEmptyListForAKnownASWithNoPrefixOfTheFamily(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	geoiptest.WriteASN(t, f.ASNDB, "203.0.113.0,203.0.113.255,AS64500,V4OnlyNet\n")
	if err := os.WriteFile(orig, []byte("2001:db8::-2001:db8::ffff\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500", IPv6: true})
	if res.Failed || !res.Found || res.Reason != "" || len(res.ErrorLog) != 0 {
		t.Errorf("Failed=%v Found=%v Reason=%q error log=%q, want the entry resolved and nothing failed",
			res.Failed, res.Found, res.Reason, res.ErrorLog)
	}
	if _, err := os.Lstat(filepath.Join(feed.Dir, feed.Name+".fail")); !os.IsNotExist(err) {
		t.Errorf("the failure marker stands (%v), want none for an AS with no prefix of the family", err)
	}
	if got, _ := os.ReadFile(orig); string(got) != "\n" {
		t.Errorf("published copy = %q, want the empty list (one newline)", got)
	}
	if strings.Contains(res.Log, "Failed to collect ASN") {
		t.Errorf("the update log reports a failure for an AS with no prefix of the family:\n%s", res.Log)
	}
}

// Scenario (issue #4473): one AS of a list has no range of the family, another has.
// Given an IPv6 list of an AS with IPv4 rows only and an AS with an IPv6 row, when the batch runs, then the populated AS's
// range is published and the batch is not partial: nothing failed and no marker is left.
func TestWhoisKeepsAPopulatedASBesideAnASWithNoPrefixOfTheFamily(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	rows := "203.0.113.0,203.0.113.255,AS64500,V4OnlyNet\n" +
		"2001:db8:1::,2001:db8:1::ffff,AS64501,V6Net\n"
	geoiptest.WriteASN(t, f.ASNDB, rows)
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500,AS64501", IPv6: true})
	if res.Failed || !res.Found {
		t.Errorf("Failed=%v Found=%v, want the batch whole: an AS with no prefix of the family is no failed entry",
			res.Failed, res.Found)
	}
	if _, err := os.Lstat(filepath.Join(feed.Dir, feed.Name+".fail")); !os.IsNotExist(err) {
		t.Errorf("the failure marker stands (%v), want none", err)
	}
	if got, _ := os.ReadFile(orig); string(got) != "2001:db8:1::/112\n" {
		t.Errorf("published copy = %q, want the populated AS's range", got)
	}
}
