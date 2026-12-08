package feedfetch_test

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// PR #4481 review L3 and L5 (issue #4473), controls of the whole-batch budget beside an AS with no prefix of the family.

// batchClock is a batch clock that reads base for its first n readings and an hour on after them.
func batchClock(n int) func() time.Time {
	base, calls := time.Unix(1_000_000, 0), 0
	return func() time.Time {
		calls++
		if calls <= n {
			return base
		}
		return base.Add(time.Hour)
	}
}

// Scenario (L5): the batch runs out of time after it classified the AS with no prefix.
// Given an IPv6 list of AS64500 (IPv4 rows only) and AS64501, a one-minute budget and a clock that passes it only at the
// second entry's budget check, when the batch runs, then AS64500 was read and named as an AS with no IPv6 prefix, and it
// was the budget, not the second entry, that ended the batch: the timeout is in the update log and in error.log.
func TestWhoisTimingOutAfterTheNoPrefixASNamesItAndLogsTheTimeout(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	if err := os.WriteFile(f.ASNCSV, []byte(noPrefixCSV), 0o600); err != nil {
		t.Fatal(err)
	}
	f.Lookup = func(context.Context, string, string) ([]netip.Addr, error) { return nil, errors.New("lookup failed") }
	f.Now = batchClock(2)
	if err := os.WriteFile(orig, []byte("2001:db8::-2001:db8::ffff\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500,AS64501", IPv6: true, Budget: time.Minute})
	if !slices.Equal(res.NoPrefixes, []string{"AS64500"}) {
		t.Errorf("NoPrefixes = %v, want [AS64500]: the AS was read before the budget ran out; log:\n%s", res.NoPrefixes, res.Log)
	}
	if strings.Contains(res.Log, "Collecting ASN: AS64501") {
		t.Errorf("the second entry was read, want the batch ended by the budget first; log:\n%s", res.Log)
	}
	timeout := "WHOIS batch [ CorpusList ] TIMED OUT after 60s total; remaining Domain/AS entries skipped"
	if !strings.Contains(res.Log, timeout) || !slices.Contains(res.ErrorLog, timeout) {
		t.Errorf("log/error log lack %q; log:\n%s\nerror log: %q", timeout, res.Log, res.ErrorLog)
	}
	if res.Found || !res.Failed {
		t.Errorf("Found=%v Failed=%v, want nothing resolved and the batch failed", res.Found, res.Failed)
	}
}

// Scenario (L3 control): a batch of a populated AS read past the budget publishes as before.
// Given an IPv4 list of AS64500 (an IPv4 range), a one-minute budget and a clock that passes it after the entry, when the
// batch runs, then the range is published and nothing times out: only an AS with no prefix of the family read late
// counts as a timeout, as whoisconvert() failed it whenever it ended.
func TestWhoisPublishesAPopulatedASReadPastTheBudget(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	if err := os.WriteFile(f.ASNCSV, []byte(noPrefixCSV), 0o600); err != nil {
		t.Fatal(err)
	}
	f.Now = batchClock(2)
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500", Budget: time.Minute})
	if !res.Found || res.Failed || len(res.ErrorLog) != 0 {
		t.Errorf("Found=%v Failed=%v ErrorLog=%q, want the range published and no timeout; log:\n%s", res.Found, res.Failed,
			res.ErrorLog, res.Log)
	}
	if got, _ := os.ReadFile(orig); string(got) != "203.0.113.0-203.0.113.255\n" {
		t.Errorf("published copy = %q, want the AS's range", got)
	}
}

// Scenario (L3 control): an AS with no prefix of the family read within the budget still publishes the list empty.
// Given an IPv6 list of AS64500 (IPv4 rows only), a one-minute budget and a clock that never passes it, when the batch
// runs, then the AS resolved to nothing within the budget: the empty copy is published and nothing times out.
func TestWhoisPublishesANoPrefixASReadWithinTheBudget(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	if err := os.WriteFile(f.ASNCSV, []byte(noPrefixCSV), 0o600); err != nil {
		t.Fatal(err)
	}
	f.Now = batchClock(1 << 30)
	if err := os.WriteFile(orig, []byte("2001:db8::-2001:db8::ffff\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500", IPv6: true, Budget: time.Minute})
	if !res.NoPrefixesOnly || res.Failed || len(res.ErrorLog) != 0 {
		t.Errorf("NoPrefixesOnly=%v Failed=%v ErrorLog=%q, want the empty copy and no timeout; log:\n%s", res.NoPrefixesOnly,
			res.Failed, res.ErrorLog, res.Log)
	}
	if got, _ := os.ReadFile(orig); string(got) != "\n" {
		t.Errorf("published copy = %q, want the empty copy", got)
	}
}
