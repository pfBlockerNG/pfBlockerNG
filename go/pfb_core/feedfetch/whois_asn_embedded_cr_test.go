package feedfetch_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// PR #4481 review F2 (issue #4473): the asn field names AS64500 only when a comma or the line's end follows it. A carriage
// return inside the field, as in "AS64500\r1", is part of another value.

// Scenario: an IPv6 row whose asn field is "AS64500\r1", in a five-field and a three-field row.
// Given that asn.csv and an IPv4 list of AS64500 with a copy a previous run published, when the batch runs, then AS64500
// is no AS asn.csv lists: the entry fails, the previous copy stays and the marker is left.
func TestWhoisReadsNoASFromAFieldWithAnEmbeddedCarriageReturn(t *testing.T) {
	for _, tc := range []struct{ name, row string }{
		{"five fields", "2001:db8::,2001:db8::ffff,AS64500\r1,Net,net.example\n"},
		{"three fields", "2001:db8::,2001:db8::ffff,AS64500\r1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, feed, orig := whoisFixture(t)
			if err := os.WriteFile(f.ASNCSV, []byte("start_ip,end_ip,asn,name,domain\n"+tc.row), 0o600); err != nil {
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
