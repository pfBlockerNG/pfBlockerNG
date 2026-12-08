package feedfetch_test

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// PR #4481 review F1-F4 (issue #4473), controls.

// Scenario (F4): the only entry, an AS with no prefix of the family, is classified past the budget.
// Given an IPv6 list of AS64500 (IPv4 rows only), a one-minute budget and a clock that passes it after the entry's budget
// check, when the batch runs, then AS64500 was classified, and named, before the timeout, whose line says the AS was read
// past the budget and claims no entry was skipped.
func TestWhoisNamesTheNoPrefixASItReadPastTheBudget(t *testing.T) {
	f, feed, _ := whoisFixture(t)
	if err := os.WriteFile(f.ASNCSV, []byte(noPrefixCSV), 0o600); err != nil {
		t.Fatal(err)
	}
	f.Now = batchClock(2)
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500", IPv6: true, Budget: time.Minute})
	if !slices.Equal(res.NoPrefixes, []string{"AS64500"}) || res.Found || !res.Failed {
		t.Errorf("NoPrefixes=%v Found=%v Failed=%v, want AS64500 named and the batch failed; log:\n%s", res.NoPrefixes,
			res.Found, res.Failed, res.Log)
	}
	want := []string{"WHOIS batch [ CorpusList ] TIMED OUT after 60s total; AS64500 was read past it"}
	if !slices.Equal(res.ErrorLog, want) || strings.Contains(res.Log, "skipped") {
		t.Errorf("error log = %q, want %q and nothing skipped; log:\n%s", res.ErrorLog, want, res.Log)
	}
}

// Scenario (F3): the pre-entry budget check alone ends the batch.
// Given an IPv6 list of AS64500 (IPv4 rows only) and AS64501, a one-minute budget and a clock that passes it only at the
// second entry's budget check, when the batch runs, then AS64500 was read in time, AS64501 was skipped, and the one
// timeout line says the remaining entries were skipped; the previous copy stays.
func TestWhoisReportsSkippedEntriesOnlyWhenTheBudgetCheckStopsTheBatch(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	if err := os.WriteFile(f.ASNCSV, []byte(noPrefixCSV), 0o600); err != nil {
		t.Fatal(err)
	}
	f.Now = batchClock(3)
	if err := os.WriteFile(orig, []byte("2001:db8::-2001:db8::ffff\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500,AS64501", IPv6: true, Budget: time.Minute})
	want := []string{"WHOIS batch [ CorpusList ] TIMED OUT after 60s total; remaining Domain/AS entries skipped"}
	if !slices.Equal(res.ErrorLog, want) || strings.Contains(res.Log, "Collecting ASN: AS64501") {
		t.Errorf("error log = %q, want only %q and AS64501 unread; log:\n%s", res.ErrorLog, want, res.Log)
	}
	if !slices.Equal(res.NoPrefixes, []string{"AS64500"}) || res.Found || !res.Failed {
		t.Errorf("NoPrefixes=%v Found=%v Failed=%v, want AS64500 named and the batch failed", res.NoPrefixes, res.Found,
			res.Failed)
	}
	if got, _ := os.ReadFile(orig); string(got) != "2001:db8::-2001:db8::ffff\n" {
		t.Errorf("published copy = %q, want the previous one kept", got)
	}
}

// Scenario (F3): an AS with no prefix read in time beside a populated entry that ends late is a mixed success.
// Given the batch of TestWhoisPublishesALatePopulatedEntryAfterANoPrefixASReadInTime, when it runs, then no entry failed:
// the batch is not failed and leaves no marker, as for the same batch read in time (an AS with no prefix is never a
// failure, issue #4473; devel failed it).
func TestWhoisLeavesNoFailureForALatePopulatedEntryAfterANoPrefixASReadInTime(t *testing.T) {
	f, feed, _ := whoisFixture(t)
	if err := os.WriteFile(f.ASNCSV, []byte(noPrefixCSV), 0o600); err != nil {
		t.Fatal(err)
	}
	base, late := time.Unix(1_000_000, 0), false
	f.Now = func() time.Time {
		if late {
			return base.Add(time.Hour)
		}
		return base
	}
	f.Lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		late = true
		return []netip.Addr{netip.MustParseAddr("2001:db8::5")}, nil
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500,host.example", IPv6: true,
		Budget: time.Minute})
	if res.Failed {
		t.Errorf("Failed = true, want a mixed success; log:\n%s", res.Log)
	}
	if _, err := os.Lstat(filepath.Join(feed.Dir, feed.Name+".fail")); err == nil {
		t.Error("the failure marker was left, want none")
	}
}

// Scenario (F2): a CRLF row of three fields whose asn field ends the line.
// Given asn.csv with CRLF line ends whose only row is "198.51.100.0,198.51.100.255,AS64500" (with or without a final line
// end), when an IPv4 list of AS64500 runs, then its range is collected; when an IPv6 list runs, the AS has no IPv6 prefix.
func TestWhoisReadsACRLFRowWhoseASNFieldEndsTheLine(t *testing.T) {
	for _, tc := range []struct{ name, tail string }{{"a final CRLF", "\r\n"}, {"a final CR", "\r"}} {
		t.Run(tc.name, func(t *testing.T) {
			f, feed, orig := whoisFixture(t)
			csv := "start_ip,end_ip,asn\r\n198.51.100.0,198.51.100.255,AS64500" + tc.tail
			if err := os.WriteFile(f.ASNCSV, []byte(csv), 0o600); err != nil {
				t.Fatal(err)
			}
			res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500"})
			if got, _ := os.ReadFile(orig); !res.Found || res.Failed || string(got) != "198.51.100.0-198.51.100.255\n" {
				t.Errorf("IPv4: Found=%v Failed=%v copy=%q, want the range; log:\n%s", res.Found, res.Failed, got, res.Log)
			}
			res = f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500", IPv6: true})
			if !res.NoPrefixesOnly || !slices.Equal(res.NoPrefixes, []string{"AS64500"}) {
				t.Errorf("IPv6: NoPrefixesOnly=%v NoPrefixes=%v, want AS64500 with no IPv6 prefix; log:\n%s",
					res.NoPrefixesOnly, res.NoPrefixes, res.Log)
			}
		})
	}
}

// Scenario (F1): asn.csv lists AS64500 with an IPv4 range and ends in a record left open.
// Given that asn.csv, when an IPv4 list of AS64500 runs, then its range is still collected, as grep collects it: only the
// knowledge that the AS has no prefix of the family needs the file read whole.
func TestWhoisStillCollectsRangesFromAFileEndingInAnOpenRecord(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	csv := "start_ip,end_ip,asn,name,domain\n198.51.100.0,198.51.100.255,AS64500,Net,net.example\n" +
		"2001:db8::,2001:db8::ffff,AS64500,\"Unfinished\n"
	if err := os.WriteFile(f.ASNCSV, []byte(csv), 0o600); err != nil {
		t.Fatal(err)
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500"})
	if got, _ := os.ReadFile(orig); !res.Found || res.Failed || string(got) != "198.51.100.0-198.51.100.255\n" {
		t.Errorf("Found=%v Failed=%v copy=%q, want the range; log:\n%s", res.Found, res.Failed, got, res.Log)
	}
}
