package feedfetch_test

import (
	"context"
	"os"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Issue #4473 (PR #4481 review CR-a), controls: an asn field that ends the line names its AS only as the whole asn
// column, and a row of the list's family that it names gives its range, as a quoted asn field's row does.

// Given asn.csv lists AS64500 only in a three-field IPv4 row, when an IPv4 list of AS64500 runs, then the row's range is
// the copy: the AS is not reported with no IPv4 prefix, which would publish the list empty.
func TestWhoisCollectsTheRangeOfARowWhoseASNFieldEndsTheLine(t *testing.T) {
	f, feed, orig := whoisFixture(t)
	if err := os.WriteFile(f.ASNCSV, []byte("start_ip,end_ip,asn,name,domain\n198.51.100.0,198.51.100.255,AS64500\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500", IPv6: false})
	if !res.Found || res.Failed || res.NoPrefixesOnly || len(res.NoPrefixes) != 0 {
		t.Errorf("Found=%v Failed=%v NoPrefixesOnly=%v NoPrefixes=%q, want Found with no AS lacking a prefix",
			res.Found, res.Failed, res.NoPrefixesOnly, res.NoPrefixes)
	}
	if got, _ := os.ReadFile(orig); string(got) != "198.51.100.0-198.51.100.255\n" {
		t.Errorf("published copy = %q, want the row's range", got)
	}
}

// Given asn.csv holds AS64500 at a line's end only outside its asn column, or only as the start of a longer AS, when an
// IPv4 list of AS64500 runs, then asn.csv does not list the AS: the entry fails, nothing is named with no prefix, and the
// previous copy stays.
func TestWhoisCountsAnASAtTheLineEndOnlyAsTheWholeASNColumn(t *testing.T) {
	for _, tc := range []struct{ name, row string }{
		{"the name column ends the IPv4 line with the AS", "198.51.100.0,198.51.100.255,AS64501,AS64500\n"},
		{"the name column ends the IPv6 line with the AS", "2001:db8::,2001:db8::ffff,AS64501,AS64500\n"},
		{"a longer AS ends the line", "2001:db8::,2001:db8::ffff,AS645001\n"},
		{"a two-field row has no asn column", "198.51.100.0,AS64500\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, feed, orig := whoisFixture(t)
			if err := os.WriteFile(orig, []byte("203.0.113.0-203.0.113.255\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f.ASNCSV, []byte("start_ip,end_ip,asn,name,domain\n"+tc.row), 0o600); err != nil {
				t.Fatal(err)
			}
			res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500", IPv6: false})
			if res.Found || !res.Failed || res.NoPrefixesOnly || len(res.NoPrefixes) != 0 {
				t.Errorf("Found=%v Failed=%v NoPrefixesOnly=%v NoPrefixes=%q, want a failed entry and no AS lacking a prefix",
					res.Found, res.Failed, res.NoPrefixesOnly, res.NoPrefixes)
			}
			if got, _ := os.ReadFile(orig); string(got) != "203.0.113.0-203.0.113.255\n" {
				t.Errorf("published copy = %q, want the previous copy kept", got)
			}
		})
	}
}
