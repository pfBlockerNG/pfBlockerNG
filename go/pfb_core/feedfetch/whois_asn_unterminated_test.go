package feedfetch_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// PR #4481 review F1 (issue #4473): an asn.csv whose last record leaves a quoted field open was not read whole, so it
// never makes an AS known: the entry fails and the previous copy stays, as before.

// Scenario: the last row of asn.csv names AS64500 with an IPv6 range and a quoted name that never closes.
// Given that asn.csv, with or without a final newline, and an IPv4 list of AS64500 with a copy a previous run published,
// when the batch runs, then AS64500 is no AS known to have no IPv4 prefix: the entry fails, the previous copy stays and
// the marker is left.
func TestWhoisKnowsNoASFromARecordLeftOpenAtTheEndOfTheFile(t *testing.T) {
	for _, tc := range []struct{ name, tail string }{{"no final newline", ""}, {"a final newline", "\n"}} {
		t.Run(tc.name, func(t *testing.T) {
			f, feed, orig := whoisFixture(t)
			csv := "start_ip,end_ip,asn,name,domain\n2001:db8::,2001:db8::ffff,AS64500,\"Unfinished" + tc.tail
			if err := os.WriteFile(f.ASNCSV, []byte(csv), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(orig, []byte("198.51.100.0-198.51.100.255\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500"})
			if res.Found || !res.Failed || res.NoPrefixesOnly || len(res.NoPrefixes) != 0 {
				t.Errorf("Found=%v Failed=%v NoPrefixesOnly=%v NoPrefixes=%v, want the entry failed; log:\n%s", res.Found,
					res.Failed, res.NoPrefixesOnly, res.NoPrefixes, res.Log)
			}
			if got, _ := os.ReadFile(orig); string(got) != "198.51.100.0-198.51.100.255\n" {
				t.Errorf("published copy = %q, want the previous one kept", got)
			}
			if _, err := os.Lstat(filepath.Join(feed.Dir, feed.Name+".fail")); err != nil {
				t.Errorf("the failure marker is missing (%v), want it left", err)
			}
		})
	}
}
