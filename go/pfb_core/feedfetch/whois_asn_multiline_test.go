package feedfetch_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// PR #4481 review L2 (issue #4473): asn.csv names an AS only in the asn column of a record. A line inside a quoted
// organisation name that spans lines is no record, whatever it looks like, so it never makes an AS known.

// Scenario: a quoted name whose continuation line reads like a row of an AS that asn.csv does not list.
// Given asn.csv whose AS64500 row has a quoted name spanning two lines, the second starting
// "192.0.2.0,192.0.2.255,AS64599,", and an IPv6 list of AS64599 with a copy a previous run published, when the batch
// runs, then AS64599 is no AS asn.csv lists: the entry fails, as it did before, the previous copy stays and the
// marker is left; the AS is never reported as one with no IPv6 prefix.
func TestWhoisReadsNoASFromALineInsideAQuotedName(t *testing.T) {
	for _, tc := range []struct{ name, eol string }{{"LF", "\n"}, {"CRLF", "\r\n"}} {
		t.Run(tc.name, func(t *testing.T) {
			f, feed, orig := whoisFixture(t)
			csv := "start_ip,end_ip,asn,name,domain" + tc.eol +
				`198.51.100.0,198.51.100.255,AS64500,"Example Net` + tc.eol +
				`192.0.2.0,192.0.2.255,AS64599,second line of the name",example.net` + tc.eol
			if err := os.WriteFile(f.ASNCSV, []byte(csv), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(orig, []byte("2001:db8::-2001:db8::ffff\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64599", IPv6: true})
			if res.Found || !res.Failed || res.NoPrefixesOnly || len(res.NoPrefixes) != 0 {
				t.Errorf("Found=%v Failed=%v NoPrefixesOnly=%v NoPrefixes=%v, want the entry failed and no AS with no prefix; log:\n%s",
					res.Found, res.Failed, res.NoPrefixesOnly, res.NoPrefixes, res.Log)
			}
			if got, _ := os.ReadFile(orig); string(got) != "2001:db8::-2001:db8::ffff\n" {
				t.Errorf("published copy = %q, want the previous one kept", got)
			}
			if _, err := os.Lstat(filepath.Join(feed.Dir, feed.Name+".fail")); err != nil {
				t.Errorf("the failure marker is missing (%v), want it left", err)
			}
		})
	}
}
