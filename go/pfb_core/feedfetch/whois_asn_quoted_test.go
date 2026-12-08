package feedfetch_test

import (
	"context"
	"os"
	"reflect"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Issue #4473 (PR #4481 review D1/N1): an asn.csv row whose asn field is quoted, "AS64500", with no bare ,AS64500,
// anywhere else on the line, still names AS64500. Given such a row, when an IPv4 list of AS64500 runs, then a row of
// the list's family is collected as its range, and a row of only the other family is the exclusive no-prefix outcome.
func TestWhoisReadsAQuotedASNField(t *testing.T) {
	for _, tc := range []struct {
		name, csv, copy string
		found, noPrefix bool
	}{
		{"a quoted asn row of the list's family is collected",
			"start_ip,end_ip,asn,name,domain\n198.51.100.0,198.51.100.255,\"AS64500\",Example,example.net\n",
			"198.51.100.0-198.51.100.255\n", true, false},
		{"a quoted asn row of only the other family has no prefix",
			"start_ip,end_ip,asn,name,domain\n2001:db8:1::,2001:db8:1::ffff,\"AS64500\",Example,example.net\n",
			"\n", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, feed, orig := whoisFixture(t)
			if err := os.WriteFile(f.ASNCSV, []byte(tc.csv), 0o600); err != nil {
				t.Fatal(err)
			}
			res := f.Whois(context.Background(), feed, feedfetch.WhoisRequest{List: "AS64500", IPv6: false})
			var want []string
			if tc.noPrefix {
				want = []string{"AS64500"}
			}
			if res.Found != tc.found || res.Failed || res.NoPrefixesOnly != tc.noPrefix || !reflect.DeepEqual(res.NoPrefixes, want) {
				t.Errorf("Found=%v Failed=%v NoPrefixesOnly=%v NoPrefixes=%q, want Found=%v Failed=false NoPrefixesOnly=%v",
					res.Found, res.Failed, res.NoPrefixesOnly, res.NoPrefixes, tc.found, tc.noPrefix)
			}
			if got, _ := os.ReadFile(orig); string(got) != tc.copy {
				t.Errorf("published copy = %q, want %q", got, tc.copy)
			}
		})
	}
}
