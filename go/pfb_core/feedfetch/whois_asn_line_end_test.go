package feedfetch_test

import (
	"context"
	"os"
	"reflect"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Issue #4473 (PR #4481 review CR-a): an asn.csv row of three fields, whose bare asn field ends the line, names its AS as
// the quoted field does. The ASN table converter reads the same asn.csv and takes such a row (tests/geoip/fixtures/asn/
// row-without-a-name.json). Given asn.csv lists AS64500 only in such a row of the other family, when an IPv4 list of
// AS64500 runs, then the AS is known with no IPv4 prefix: the exclusive no-prefix outcome, not a failed entry.
func TestWhoisReadsAnASNFieldThatEndsTheLine(t *testing.T) {
	for _, tc := range []struct{ name, csv string }{
		{"the asn field ends the line", "start_ip,end_ip,asn,name,domain\n2001:db8::,2001:db8::ffff,AS64500\n"},
		{"the asn field ends a CRLF line", "start_ip,end_ip,asn,name,domain\r\n2001:db8::,2001:db8::ffff,AS64500\r\n"},
		{"the asn field ends the file", "start_ip,end_ip,asn,name,domain\n2001:db8::,2001:db8::ffff,AS64500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, feed, orig := whoisFixture(t)
			if err := os.WriteFile(f.ASNCSV, []byte(tc.csv), 0o600); err != nil {
				t.Fatal(err)
			}
			res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500", IPv6: false})
			if !res.Found || res.Failed || !res.NoPrefixesOnly || !reflect.DeepEqual(res.NoPrefixes, []string{"AS64500"}) {
				t.Errorf("Found=%v Failed=%v NoPrefixesOnly=%v NoPrefixes=%q, want Found, not Failed, NoPrefixesOnly, [AS64500]",
					res.Found, res.Failed, res.NoPrefixesOnly, res.NoPrefixes)
			}
			if got, _ := os.ReadFile(orig); string(got) != "\n" {
				t.Errorf("published copy = %q, want the empty copy %q", got, "\n")
			}
		})
	}
}
