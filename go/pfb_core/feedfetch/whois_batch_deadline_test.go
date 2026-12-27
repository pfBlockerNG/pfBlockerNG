package feedfetch_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// PR #4481 review L3 (issue #4473): a batch whose last AS with no prefix of the family finishes past the whole-batch
// budget ran out of time; it never publishes the empty copy.

// Scenario: the only entry, an AS with no prefix of the family, is read past the budget.
// Given an IPv6 list of AS64500, which asn.mmdb lists with IPv4 rows only, a one-minute budget, a clock that reads the
// start for the batch's start and the entry's budget check and an hour on after the entry, and the copy a previous run
// published, when the batch runs, then the batch timed out: it fails, the previous copy stays, the marker is left, and
// the update and error logs record the timeout.
func TestWhoisWhoseLastNoPrefixASEndsPastTheBudgetTimesOut(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	geoiptest.WriteASN(t, f.ASNDB, noPrefixRows)
	base, calls := time.Unix(1_000_000, 0), 0
	f.Now = func() time.Time {
		calls++
		if calls <= 2 {
			return base
		}
		return base.Add(time.Hour)
	}
	if err := os.WriteFile(orig, []byte("2001:db8::-2001:db8::ffff\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500", IPv6: true, Budget: time.Minute})
	if res.Found || !res.Failed || res.NoPrefixesOnly {
		t.Errorf("Found=%v Failed=%v NoPrefixesOnly=%v, want the batch timed out with nothing resolved; log:\n%s",
			res.Found, res.Failed, res.NoPrefixesOnly, res.Log)
	}
	if got, _ := os.ReadFile(orig); string(got) != "2001:db8::-2001:db8::ffff\n" {
		t.Errorf("published copy = %q, want the previous one kept", got)
	}
	if _, err := os.Lstat(filepath.Join(feed.Dir, feed.Name+".fail")); err != nil {
		t.Errorf("the failure marker is missing (%v), want it left", err)
	}
	timeout := "WHOIS batch [ CorpusList ] TIMED OUT after 60s total"
	if !strings.Contains(res.Log, timeout) || len(res.ErrorLog) != 1 || !strings.Contains(res.ErrorLog[0], timeout) {
		t.Errorf("log/error log lack %q; log:\n%s\nerror log: %q", timeout, res.Log, res.ErrorLog)
	}
}
